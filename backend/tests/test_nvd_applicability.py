import unittest
from dataclasses import replace

from app.nvd_applicability import Condition, Group, Installation, evaluate


APP = ("a", "example", "client", "*", "*", "*", "*", "*", "*", "*", "*")
OBS = Installation((*APP[:3], "2.10.0", *([None] * 7)), reviewed=True, ecosystem="nuget")
RULE = Condition(APP, start="2.9.0", end="2.11.0")


class ApplicabilityTests(unittest.TestCase):
    def test_bounds(self):
        for field, inclusive in [("start", "include_start"), ("end", "include_end")]:
            for flag in (True, False):
                rule = replace(RULE, **{field: "2.10.0", inclusive: flag})
                self.assertEqual(evaluate(rule, OBS), "match" if flag else "excluded")

    def test_missing_and_unreviewed(self):
        for observation in [replace(OBS, reviewed=False), replace(OBS, ecosystem="generic"),
                            replace(OBS, fields=("a", None, *OBS.fields[2:])),
                            replace(OBS, fields=(*APP[:3], "rolling", *OBS.fields[4:]))]:
            self.assertEqual(evaluate(RULE, observation), "unknown")

    def test_attributes(self):
        missing = replace(OBS, fields=(*APP[:3], None, *OBS.fields[4:]))
        self.assertEqual(evaluate(Condition(APP), missing), "unknown")
        target = Condition((*APP[:9], "-", "*"))
        self.assertEqual(evaluate(target, OBS), "unknown")
        for hw, expected in [("-", "match"), ("x64", "excluded")]:
            observed = replace(OBS, fields=(*OBS.fields[:9], hw, None))
            self.assertEqual(evaluate(target, observed), expected)
            self.assertEqual(evaluate(RULE, observed), "match")

    def test_environment(self):
        # Environmental predicates are independently resolved for the same installation.
        for flag, expected in [(None, "unknown"), (False, "match"), (True, "excluded")]:
            excluded = Group("OR", (flag, False), negate=True)
            for terms in [(True, excluded), (excluded, True)]:
                self.assertEqual(evaluate(RULE, OBS, Group("AND", terms)), expected)
        other = replace(OBS, fields=("a", "other", *OBS.fields[2:]))
        self.assertEqual(evaluate(RULE, other, Group("OR", (True, None))), "excluded")

    def test_conflict(self):
        self.assertEqual(evaluate(RULE, OBS, vendor=False), "conflict")
        self.assertEqual(evaluate(replace(RULE, start="2.10.1"), OBS, vendor=True), "conflict")

    def test_invalid_or_excessive(self):
        for rule in [replace(RULE, start="9.0.0"), replace(RULE, end="rolling"),
                     Condition(APP[:3]), Condition(("a", "ex*", *APP[2:]))]:
            self.assertEqual(evaluate(rule, OBS), "unknown")
        nested = True
        for _ in range(20):
            nested = Group("AND", (nested,))
        for invalid in [nested, Group("OR", (True, 0)), Group("AND", ()), Group("OR", (True,) * 300)]:
            self.assertEqual(evaluate(RULE, OBS, invalid), "unknown")
