"""License policy findings: exact license identities, reviewed rules and stable finding identity."""

import copy
import json
import unittest
from pathlib import Path

FIXTURE = Path(__file__).parent / "fixtures/sbom230/cyclonedx.json"


def cyclonedx(components, *, version=1):
    """A synthetic single-artifact declaration with the given (name, version, [license ids]) rows."""
    doc = json.loads(FIXTURE.read_bytes())
    doc["version"] = version
    doc["components"] = []
    links = [{"ref": "app", "dependsOn": []}]
    for name, release, licenses in components:
        row = {"type": "library", "bom-ref": name, "name": name, "version": release,
               "purl": f"pkg:generic/{name}@{release}"}
        if licenses:
            row["licenses"] = [{"license": {"id": value, **({"acknowledgement": kind} if kind else {})}}
                               for value, kind in licenses]
        doc["components"].append(row)
        links[0]["dependsOn"].append(name)
        links.append({"ref": name, "dependsOn": []})
    doc["dependencies"] = links
    return json.dumps(doc).encode()


class LicenseIdentityTests(unittest.TestCase):
    def test_single_identities_normalize_case_insensitively_to_one_exact_key(self):
        from app.license_policy import license_alternatives

        self.assertEqual(license_alternatives("MIT"), (frozenset({"mit"}),))
        self.assertEqual(license_alternatives("gpl-3.0-ONLY"), (frozenset({"gpl-3.0-only"}),))
        self.assertEqual(license_alternatives("GPL-2.0-or-later"), (frozenset({"gpl-2.0-or-later"}),))
        # Exact identity: a version or suffix difference is a different license.
        self.assertNotEqual(license_alternatives("GPL-3.0-only"), license_alternatives("GPL-3.0-or-later"))
        self.assertEqual(license_alternatives("LicenseRef-Internal-1"), (frozenset({"licenseref-internal-1"}),))

    def test_exception_is_part_of_the_exact_identity(self):
        from app.license_policy import license_alternatives

        self.assertEqual(license_alternatives("GPL-2.0-only WITH Classpath-exception-2.0"),
                         (frozenset({"gpl-2.0-only with classpath-exception-2.0"}),))

    def test_conjunction_and_disjunction_expand_to_bounded_alternatives(self):
        from app.license_policy import license_alternatives

        self.assertEqual(license_alternatives("MIT AND Apache-2.0"), (frozenset({"mit", "apache-2.0"}),))
        self.assertEqual(set(license_alternatives("MIT OR GPL-3.0-only")),
                         {frozenset({"mit"}), frozenset({"gpl-3.0-only"})})
        self.assertEqual(set(license_alternatives("(MIT OR BSD-3-Clause) AND Zlib")),
                         {frozenset({"mit", "zlib"}), frozenset({"bsd-3-clause", "zlib"})})

    def test_unresolvable_text_is_unresolved_never_allowed_or_denied(self):
        from app.license_policy import license_alternatives

        for value in ("NOASSERTION", "NONE", "Custom License", "MIT AND", "(MIT", "MIT OR OR BSD-3-Clause",
                      "MIT WITH", "", " MIT", "MIT\u0000", "a" * 201, "MIT+ +", "WITH MIT"):
            with self.subTest(value=value):
                self.assertIsNone(license_alternatives(value))

    def test_expansion_is_bounded(self):
        from app.license_policy import license_alternatives

        wide = " AND ".join(f"(L{i}a OR L{i}b)" for i in range(8))
        self.assertIsNone(license_alternatives(wide))
        deep = "(" * 40 + "MIT" + ")" * 40
        self.assertIsNone(license_alternatives(deep))


class PolicyRuleTests(unittest.TestCase):
    def test_rules_are_canonical_exact_identities_with_a_stable_digest(self):
        from app.license_policy import parse_rules

        first = parse_rules({"deny": ["GPL-3.0-only", "agpl-3.0-only"], "allow": ["MIT"]})
        second = parse_rules({"allow": ["mit"], "deny": ["AGPL-3.0-ONLY", "gpl-3.0-only"]})
        self.assertEqual(first.deny, frozenset({"gpl-3.0-only", "agpl-3.0-only"}))
        self.assertEqual(first.canonical, second.canonical)
        self.assertEqual(first.digest, second.digest)
        self.assertRegex(first.digest, "^[a-f0-9]{64}$")
        self.assertNotEqual(first.digest, parse_rules({"deny": ["GPL-3.0-only"], "allow": ["MIT"]}).digest)

    def test_invalid_or_ambiguous_rules_are_refused(self):
        from app.license_policy import PolicyError, parse_rules

        for rules in ({"deny": ["MIT"], "allow": ["mit"]}, {"deny": ["MIT OR GPL-3.0-only"]},
                      {"deny": ["MIT", "MIT"]}, {"deny": []}, {"deny": ["NOASSERTION"]},
                      {"deny": ["MIT"], "extra": []}, {"deny": "MIT"}, {"deny": [1]}, [],
                      {"deny": [f"L{i}" for i in range(513)]}, {"deny": ["Custom License"]}):
            with self.subTest(rules=rules), self.assertRaises(PolicyError):
                parse_rules(rules)


class EvaluationTests(unittest.TestCase):
    def setUp(self):
        from app.license_policy import parse_rules
        from app.sbom_import import normalize_sbom

        self.rules = parse_rules({"deny": ["GPL-3.0-only", "AGPL-3.0-only"], "allow": ["MIT"]})
        self.graph = normalize_sbom(cyclonedx([
            ("lib-mit", "1.0.0", [("MIT", "declared")]),
            ("lib-gpl", "2.0.0", [("GPL-3.0-only", "declared")]),
            ("lib-both", "3.0.0", [("GPL-3.0-only", None), ("AGPL-3.0-only", None)]),
            ("lib-concluded", "4.0.0", [("GPL-3.0-only", "declared"), ("MIT", "concluded")]),
            ("lib-none", "5.0.0", []),
            ("lib-unlisted", "6.0.0", [("BSD-3-Clause", "declared")]),
        ]), site_id="site-a")
        self.subject = dict(site_id="site-a", asset_key="key-a", asset_id="asset-a", artifact="a" * 64,
                            digest=self.graph.digest, generation=1)

    def evaluate(self, *subjects):
        from app.license_policy import evaluate_declarations

        return evaluate_declarations([(s, g) for s, g in subjects], self.rules)

    def test_one_finding_per_asset_component_and_denied_set(self):
        result = self.evaluate((self.subject, self.graph))
        found = {(f["component"], f["denied_licenses"]) for f in result.findings.values()}
        self.assertEqual(found, {("pkg:generic/lib-gpl", ("gpl-3.0-only",)),
                                 ("pkg:generic/lib-both", ("agpl-3.0-only", "gpl-3.0-only"))})

    def test_concluded_license_takes_precedence_over_declared(self):
        result = self.evaluate((self.subject, self.graph))
        self.assertNotIn("pkg:generic/lib-concluded", {f["component"] for f in result.findings.values()})
        verdicts = {v["component"]: v for v in result.components}
        self.assertEqual(verdicts["pkg:generic/lib-concluded"]["basis"], "concluded")
        self.assertEqual(verdicts["pkg:generic/lib-concluded"]["verdict"], "allowed")

    def test_absent_unlisted_and_unresolved_licenses_never_open_findings(self):
        result = self.evaluate((self.subject, self.graph))
        verdicts = {v["component"]: v["verdict"] for v in result.components}
        self.assertEqual(verdicts["pkg:generic/lib-none"], "unresolved")
        self.assertEqual(verdicts["pkg:generic/lib-unlisted"], "not-covered")
        self.assertEqual(verdicts["pkg:generic/lib-mit"], "allowed")
        self.assertEqual(verdicts["pkg:generic/lib-gpl"], "denied")

    def test_a_disjunction_with_a_permitted_choice_needs_review_not_a_finding(self):
        from app.license_policy import component_verdict

        self.assertEqual(component_verdict((frozenset({"mit"}), frozenset({"gpl-3.0-only"})), self.rules),
                         ("review", ()))
        self.assertEqual(component_verdict((frozenset({"agpl-3.0-only"}), frozenset({"gpl-3.0-only"})), self.rules),
                         ("denied", ("agpl-3.0-only", "gpl-3.0-only")))
        self.assertEqual(component_verdict(None, self.rules), ("unresolved", ()))

    def test_finding_identity_is_stable_across_versions_and_artifacts_but_not_sites_or_sets(self):
        from app.license_policy import finding_key
        from app.sbom_import import normalize_sbom

        key = finding_key("site-a", "key-a", "pkg:generic/lib-gpl", ("gpl-3.0-only",))
        self.assertRegex(key, "^[a-f0-9]{64}$")
        self.assertNotEqual(key, finding_key("site-b", "key-a", "pkg:generic/lib-gpl", ("gpl-3.0-only",)))
        self.assertNotEqual(key, finding_key("site-a", "key-b", "pkg:generic/lib-gpl", ("gpl-3.0-only",)))
        self.assertNotEqual(key, finding_key("site-a", "key-a", "pkg:generic/lib-gpl",
                                             ("agpl-3.0-only", "gpl-3.0-only")))
        upgraded = normalize_sbom(cyclonedx([("lib-gpl", "2.1.0", [("GPL-3.0-only", "declared")])], version=2),
                                  site_id="site-a")
        other = dict(self.subject, artifact="b" * 64, digest=upgraded.digest, generation=4)
        result = self.evaluate((self.subject, self.graph), (other, upgraded))
        finding = result.findings[key]
        self.assertEqual(finding["versions"], ["2.0.0", "2.1.0"])
        self.assertEqual([e["artifact"] for e in finding["evidence"]], ["a" * 64, "b" * 64])
        self.assertEqual(len([f for f in result.findings.values() if f["component"] == "pkg:generic/lib-gpl"]), 1)

    def test_evaluation_is_deterministic_regardless_of_input_order(self):
        from app.license_policy import evidence_fingerprint
        from app.sbom_import import normalize_sbom

        upgraded = normalize_sbom(cyclonedx([("lib-gpl", "2.1.0", [("GPL-3.0-only", "declared")])], version=2),
                                  site_id="site-a")
        other = dict(self.subject, artifact="b" * 64, digest=upgraded.digest, generation=4)
        forward = self.evaluate((self.subject, self.graph), (other, upgraded))
        backward = self.evaluate((other, upgraded), (self.subject, self.graph))
        self.assertEqual(forward.findings, backward.findings)
        self.assertEqual(evidence_fingerprint([self.subject, other]), evidence_fingerprint([other, self.subject]))
        self.assertNotEqual(evidence_fingerprint([self.subject]), evidence_fingerprint([self.subject, other]))

    def test_a_declaration_for_another_site_is_refused(self):
        from app.license_policy import evaluate_declarations

        with self.assertRaises(ValueError):
            evaluate_declarations([(dict(self.subject, site_id="site-b"), self.graph)], self.rules)
        # A later subject from another site never joins a batch, even with a same-site declaration.
        with self.assertRaises(ValueError):
            evaluate_declarations([(self.subject, self.graph),
                                   (dict(self.subject, site_id="site-b", asset_key="key-b"), self.graph)], self.rules)

    def test_verdicts_are_summarized_without_building_component_rows(self):
        from unittest.mock import patch

        from app.license_policy import evaluate_declarations

        result = self.evaluate((self.subject, self.graph))
        # Root (no license), lib-none: unresolved; lib-unlisted: not covered; lib-mit and lib-concluded: allowed.
        self.assertEqual(result.verdicts, {"denied": 2, "review": 0, "allowed": 2, "not-covered": 1, "unresolved": 2})
        with patch("app.license_policy.MAX_COMPONENT_ROWS", 1):
            summary = evaluate_declarations([(self.subject, self.graph)], self.rules, include_components=False)
            self.assertEqual((summary.components, len(summary.findings)), ([], 2))
            with self.assertRaises(OverflowError):
                evaluate_declarations([(self.subject, self.graph)], self.rules, include_components=True)

    def test_reserved_values_in_any_case_stay_unresolved(self):
        from app.license_policy import declaration_alternatives
        from app.sbom_import import Declaration

        for concluded in ("NONE", "noassertion", "none"):
            with self.subTest(concluded=concluded):
                row = Declaration("r", "pkg:generic/x@1", ("GPL-3.0-only",), (concluded,))
                from app.license_policy import _selected
                basis, values = _selected(row)
                self.assertEqual(basis, "concluded")
                self.assertIsNone(declaration_alternatives(values))

    def test_combined_expression_stays_within_its_published_bound(self):
        from app.license_policy import MAX_EXPRESSION_TEXT, _expression

        values = tuple(f"LicenseRef-{i:02d}" + "x" * 186 for i in range(32))
        self.assertLessEqual(len(_expression(values)), MAX_EXPRESSION_TEXT)
        self.assertLessEqual(MAX_EXPRESSION_TEXT, 8192)

    def test_spdx_expression_fields_are_evaluated(self):
        from app.license_policy import evaluate_declarations
        from app.sbom_import import normalize_sbom

        doc = json.loads((Path(__file__).parent / "fixtures/sbom230/spdx.json").read_bytes())
        doc = copy.deepcopy(doc)
        lib = next(p for p in doc["packages"] if p["SPDXID"] == "SPDXRef-lib")
        lib["licenseConcluded"] = "GPL-3.0-only AND MIT"
        graph = normalize_sbom(json.dumps(doc).encode(), site_id="site-a")
        result = evaluate_declarations([(dict(self.subject, digest=graph.digest), graph)], self.rules)
        finding, = result.findings.values()
        self.assertEqual((finding["component"], finding["denied_licenses"]), ("pkg:generic/s1-lib", ("gpl-3.0-only",)))
        self.assertEqual(finding["evidence"][0]["expression"], "GPL-3.0-only AND MIT")


if __name__ == "__main__":
    unittest.main()
