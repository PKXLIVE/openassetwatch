"""Deterministic license policy evaluation over declared software evidence.

EXPERIMENTAL. Inputs are a site's reviewed and approved rule set and that site's
current protected SBOM declarations. License identities are matched exactly after
case normalization; no category, similarity or inferred license is ever applied.
Anything that cannot be resolved stays unresolved: it is never allowed, denied or
closed on that basis. This module does no I/O.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from itertools import product
from typing import Any, Iterable

from .component_intelligence import parse_purl, purl_identity

MAX_EXPRESSION_CHARS = 200
MAX_ALTERNATIVES = 32
MAX_TERMS = 32
MAX_DEPTH = 16
MAX_RULES = 512
MAX_COMPONENT_ROWS = 20_000
# 32 entries of at most 200 characters, each parenthesized and joined by " AND ".
MAX_EXPRESSION_TEXT = MAX_TERMS * (MAX_EXPRESSION_CHARS + 2) + (MAX_TERMS - 1) * 5
VERDICTS = ("denied", "review", "allowed", "not-covered", "unresolved")

RULES_DOMAIN = "oaw.license-policy.rules.v1"
FINDING_DOMAIN = "oaw.license-policy.finding.v1"
EVIDENCE_DOMAIN = "oaw.license-policy.evidence.v1"

_TOKEN = re.compile(r"\(|\)|[A-Za-z0-9][A-Za-z0-9.\-]*\+?")
_OPERATORS = {"AND": "AND", "and": "AND", "OR": "OR", "or": "OR", "WITH": "WITH", "with": "WITH"}
# Reserved values say nothing about which license applies.
_UNRESOLVED = {"noassertion", "none"}
_NO_CONCLUSION = "NOASSERTION"

Alternatives = tuple[frozenset[str], ...]


class PolicyError(ValueError):
    """The submitted rule set is not a valid exact-identity policy."""


class _Unparsable(Exception):
    pass


def _tokens(value: str) -> list[str]:
    out, position = [], 0
    while position < len(value):
        if value[position] == " ":
            position += 1
            continue
        match = _TOKEN.match(value, position)
        if not match:
            raise _Unparsable
        out.append(match.group())
        position = match.end()
    return out


def _bounded(alternatives: Iterable[frozenset[str]]) -> Alternatives:
    unique = sorted(set(alternatives), key=lambda alt: sorted(alt))
    if len(unique) > MAX_ALTERNATIVES or any(len(alt) > MAX_TERMS for alt in unique):
        raise _Unparsable
    return tuple(unique)


def _conjoin(left: Alternatives, right: Alternatives) -> Alternatives:
    if len(left) * len(right) > MAX_ALTERNATIVES:
        raise _Unparsable
    return _bounded(a | b for a, b in product(left, right))


class _Parser:
    def __init__(self, tokens: list[str]) -> None:
        self.tokens = tokens
        self.index = 0

    def peek(self) -> str | None:
        return self.tokens[self.index] if self.index < len(self.tokens) else None

    def take(self) -> str:
        token = self.peek()
        if token is None:
            raise _Unparsable
        self.index += 1
        return token

    def disjunction(self, depth: int) -> Alternatives:
        result = self.conjunction(depth)
        while _OPERATORS.get(self.peek() or "") == "OR":
            self.take()
            result = _bounded(result + self.conjunction(depth))
        return result

    def conjunction(self, depth: int) -> Alternatives:
        result = self.atom(depth)
        while _OPERATORS.get(self.peek() or "") == "AND":
            self.take()
            result = _conjoin(result, self.atom(depth))
        return result

    def atom(self, depth: int) -> Alternatives:
        token = self.take()
        if token == "(":
            if depth >= MAX_DEPTH:
                raise _Unparsable
            inner = self.disjunction(depth + 1)
            if self.take() != ")":
                raise _Unparsable
            return inner
        identity = _identifier(token)
        if _OPERATORS.get(self.peek() or "") == "WITH":
            self.take()
            exception = self.take()
            if exception in ("(", ")") or exception in _OPERATORS or exception.endswith("+"):
                raise _Unparsable
            identity = f"{identity} with {exception.casefold()}"
        return (frozenset({identity}),)


def _identifier(token: str) -> str:
    if token in ("(", ")") or token in _OPERATORS or token.casefold() in _UNRESOLVED:
        raise _Unparsable
    return token.casefold()


def license_alternatives(value: Any) -> Alternatives | None:
    """Exact license identities as alternatives (any one alternative satisfies the expression).

    Returns None when the value is absent, reserved, malformed or exceeds the bounds.
    """
    if (not isinstance(value, str) or not 0 < len(value) <= MAX_EXPRESSION_CHARS
            or value != value.strip() or not value.isprintable()):
        return None
    try:
        parser = _Parser(_tokens(value))
        result = parser.disjunction(0)
        if parser.peek() is not None:
            return None
        return result
    except (_Unparsable, RecursionError):
        return None


@dataclass(frozen=True)
class Rules:
    deny: frozenset[str]
    allow: frozenset[str]
    canonical: str
    digest: str


def _rule_identity(value: Any) -> str:
    alternatives = license_alternatives(value)
    if alternatives is None or len(alternatives) != 1 or len(alternatives[0]) != 1:
        raise PolicyError("each rule must name exactly one license identity")
    identity, = alternatives[0]
    return identity


def parse_rules(value: Any) -> Rules:
    """Validate and canonicalize a deny/allow rule set of exact license identities."""
    if not isinstance(value, dict) or not set(value) <= {"deny", "allow"} or "deny" not in value:
        raise PolicyError("rules must contain deny and optionally allow")
    lists = {}
    for kind in ("deny", "allow"):
        raw = value.get(kind, [])
        if not isinstance(raw, list):
            raise PolicyError("rule lists must be arrays")
        identities = [_rule_identity(item) for item in raw]
        if len(identities) != len(set(identities)):
            raise PolicyError("duplicate license identity")
        lists[kind] = identities
    if not lists["deny"]:
        raise PolicyError("a policy must deny at least one license identity")
    if len(lists["deny"]) + len(lists["allow"]) > MAX_RULES:
        raise PolicyError("too many rules")
    if set(lists["deny"]) & set(lists["allow"]):
        raise PolicyError("a license identity cannot be both denied and allowed")
    canonical = json.dumps({"allow": sorted(lists["allow"]), "deny": sorted(lists["deny"])},
                           separators=(",", ":"), sort_keys=True)
    digest = hashlib.sha256(f"{RULES_DOMAIN}\n{canonical}".encode()).hexdigest()
    return Rules(frozenset(lists["deny"]), frozenset(lists["allow"]), canonical, digest)


def rules_from_canonical(canonical: str, digest: str) -> Rules:
    """Reload stored rules, refusing any stored text that no longer matches its digest."""
    try:
        rules = parse_rules(json.loads(canonical))
    except (ValueError, RecursionError) as exc:
        raise PolicyError("stored rules are invalid") from exc
    if rules.canonical != canonical or rules.digest != digest:
        raise PolicyError("stored rules do not match their digest")
    return rules


def component_verdict(alternatives: Alternatives | None, rules: Rules) -> tuple[str, tuple[str, ...]]:
    """denied (every alternative names a denied identity), review (a choice avoids it), allowed,
    not-covered (an identity the policy does not list) or unresolved."""
    if alternatives is None:
        return "unresolved", ()
    denied = [alt & rules.deny for alt in alternatives]
    if all(denied):
        return "denied", tuple(sorted(set().union(*denied)))
    if any(denied):
        return "review", ()
    if any(alt <= rules.allow for alt in alternatives):
        return "allowed", ()
    return "not-covered", ()


def _selected(declaration) -> tuple[str, tuple[str, ...]]:
    concluded = tuple(v for v in declaration.concluded if v != _NO_CONCLUSION)
    declared = tuple(v for v in declaration.declared if v != _NO_CONCLUSION)
    unspecified = tuple(v for v in declaration.unspecified if v != _NO_CONCLUSION)
    for basis, values in (("concluded", concluded), ("declared", declared), ("unspecified", unspecified)):
        if values:
            return basis, values
    return "absent", ()


def declaration_alternatives(values: tuple[str, ...]) -> Alternatives | None:
    """Every listed license entry applies together."""
    if not values:
        return None
    result: Alternatives = (frozenset(),)
    for value in values:
        alternatives = license_alternatives(value)
        if alternatives is None:
            return None
        try:
            result = _conjoin(result, alternatives)
        except _Unparsable:
            return None
    return result


def _expression(values: tuple[str, ...]) -> str | None:
    if not values:
        return None
    return values[0] if len(values) == 1 else " AND ".join(f"({v})" for v in values)


def finding_key(site_id: str, asset_key: str, component: str, denied: tuple[str, ...]) -> str:
    """Stable identity: one finding per site, asset, versionless component and denied license set."""
    material = json.dumps([FINDING_DOMAIN, site_id, asset_key, component, sorted(denied)], separators=(",", ":"))
    return hashlib.sha256(material.encode()).hexdigest()


def evidence_fingerprint(subjects: Iterable[dict[str, Any]]) -> str:
    """Identifies the exact set of current declarations an evaluation read."""
    rows = sorted([s["asset_key"], s["artifact"], s["digest"], int(s["generation"])] for s in subjects)
    return hashlib.sha256(json.dumps([EVIDENCE_DOMAIN, rows], separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class Evaluation:
    findings: dict[str, dict[str, Any]]
    components: list[dict[str, Any]]
    verdicts: dict[str, int]


def evaluate_declarations(items: Iterable[tuple[dict[str, Any], Any]], rules: Rules, *,
                          include_components: bool = True) -> Evaluation:
    """Apply approved rules to current declarations of one site. Every subject must share its site.

    Verdict counts are always returned. Per-component rows are optional and bounded; persistence needs only findings.
    """
    findings: dict[str, dict[str, Any]] = {}
    components: list[dict[str, Any]] = []
    verdicts = dict.fromkeys(VERDICTS, 0)
    site = None
    for subject, graph in items:
        site = site or subject["site_id"]
        if subject["site_id"] != site or graph.site_id != site or graph.digest != subject["digest"]:
            raise ValueError("declaration subject mismatch")
        for declaration in graph.packages:
            package = parse_purl(declaration.purl)
            component = purl_identity(declaration.purl)
            if not package or not component:
                raise ValueError("declaration component is not a canonical package identity")
            basis, values = _selected(declaration)
            verdict, denied = component_verdict(declaration_alternatives(values), rules)
            version = package.version or ""
            verdicts[verdict] += 1
            if include_components:
                if len(components) >= MAX_COMPONENT_ROWS:
                    raise OverflowError("license evaluation capacity exceeded")
                components.append(dict(asset_key=subject["asset_key"], asset_id=subject["asset_id"],
                                       artifact=subject["artifact"], component=component, purl=declaration.purl,
                                       version=version, basis=basis, verdict=verdict, denied_licenses=list(denied)))
            if verdict != "denied":
                continue
            key = finding_key(site, subject["asset_key"], component, denied)
            finding = findings.setdefault(key, dict(
                asset_key=subject["asset_key"], asset_id=subject["asset_id"], component=component,
                denied_licenses=denied, versions=[], evidence=[]))
            if version not in finding["versions"]:
                finding["versions"].append(version)
            finding["evidence"].append(dict(artifact=subject["artifact"], digest=subject["digest"],
                                            generation=int(subject["generation"]), purl=declaration.purl,
                                            version=version, basis=basis, expression=_expression(values)))
    for finding in findings.values():
        finding["versions"].sort()
        finding["evidence"].sort(key=lambda e: (e["artifact"], e["purl"], e["generation"]))
    components.sort(key=lambda c: (c["asset_key"], c["artifact"], c["purl"]))
    return Evaluation(findings, components, verdicts)
