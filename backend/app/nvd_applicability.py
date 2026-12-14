"""Supplemental configuration evidence, never a vulnerability or remediation verdict.

One normalized CPE 2.3 vulnerable target is mandatory. Environment leaves must
already be evaluated for that installation, site and cutoff. Missing, stale or
ambiguous prerequisite evidence is None. No raw feed or unreviewed mappings.
"""

import re
from dataclasses import dataclass
from typing import Literal

from .version_intelligence import compare_versions, version_satisfies_range


@dataclass(frozen=True)
class Condition:
    fields: tuple[str, ...]
    start: str | None = None
    end: str | None = None
    include_start: bool = True
    include_end: bool = False


@dataclass(frozen=True)
class Installation:
    fields: tuple[str | None, ...]
    reviewed: bool
    ecosystem: str


@dataclass(frozen=True)
class Group:
    operator: Literal["AND", "OR"]
    terms: tuple["Group | bool | None", ...]
    negate: bool = False


def _environment(root: Group | bool | None) -> bool | None:
    remaining = 256

    def visit(node, depth):
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth > 12:
            raise ValueError("configuration size")
        if node is None or type(node) is bool:
            return node
        if (not isinstance(node, Group) or node.operator not in ("AND", "OR")
                or type(node.negate) is not bool or not isinstance(node.terms, tuple)
                or not 1 <= len(node.terms) <= 64):
            raise ValueError("invalid configuration")
        values = [visit(term, depth + 1) for term in node.terms]
        decisive = node.operator == "OR"
        if decisive not in values and None in values:
            return None
        result = decisive if decisive in values else not decisive
        return not result if node.negate else result

    return visit(root, 0)


def _literal(value: object) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r"[a-z0-9][a-z0-9._+-]{0,127}", value))


def evaluate(rule: Condition, observed: Installation, environment: Group | bool | None = True,
             *, vendor: bool | None = None) -> Literal["unknown", "conflict", "match", "excluded"]:
    """Excluded means only this configuration fails. Keep the vendor result separately."""
    if (not isinstance(rule, Condition) or not isinstance(observed, Installation)
            or observed.reviewed is not True or (vendor is not None and type(vendor) is not bool)):
        return "unknown"
    for fields in (rule.fields, observed.fields):
        if (not isinstance(fields, tuple) or len(fields) != 11 or fields[0] not in ("a", "h", "o")
                or not all(_literal(field) for field in fields[:3])):
            return "unknown"
    if not _literal(observed.fields[3]) and observed.fields[3] != "-":
        return "unknown"
    try:
        prerequisites = _environment(environment)
    except ValueError:
        return "unknown"
    if prerequisites is None:
        return "unknown"
    matched = prerequisites
    for expected, actual in zip(rule.fields, observed.fields, strict=True):
        if expected == "*":
            continue
        if not (_literal(expected) or expected == "-") or not (_literal(actual) or actual == "-"):
            return "unknown"
        matched = matched and expected == actual

    if rule.start is not None or rule.end is not None:
        version = observed.fields[3]
        if (observed.ecosystem != "nuget" or rule.fields[3] != "*" or not _literal(version)
                or type(rule.include_start) is not bool or type(rule.include_end) is not bool):
            return "unknown"
        for bound in (rule.start, rule.end):
            if bound is not None and (not _literal(bound) or compare_versions("nuget", version, bound).order is None):
                return "unknown"
        if rule.start is not None and rule.end is not None:
            order = compare_versions("nuget", rule.start, rule.end).order
            if order is None or order > 0 or (order == 0 and not (rule.include_start and rule.include_end)):
                return "unknown"
        status, _ = version_satisfies_range(
            ecosystem="nuget", installed_version=version, introduced=rule.start,
            introduced_inclusive=rule.include_start, last_affected=rule.end,
            last_affected_inclusive=rule.include_end,
        )
        if status not in ("affected", "not-affected"):
            return "unknown"
        matched = matched and status == "affected"
    if vendor is not None and vendor != matched:
        return "conflict"
    return "match" if matched else "excluded"
