"""Deterministic duplicate-asset candidate detection within one site.

Pure functions only: no database, clock or network. A candidate is a reviewable
suggestion with its evidence, never a merge. An address that two assets share
(IP reuse, DHCP) only corroborates an identity signal and is never enough on its
own. Assets of different sites are never compared.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable

DETECTOR_VERSION = "oaw.asset-duplicates.v1"
MAX_SITE_ASSETS = 5000
MAX_GROUP_SIZE = 16
MAX_CANDIDATES = 2000

_HOSTNAME = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_GENERIC_HOSTNAMES = frozenset({
    "localhost", "unknown", "android", "iphone", "ipad", "dhcp", "host", "device", "none", "null",
    "default", "router", "gateway", "esp", "espressif", "computer", "desktop", "laptop", "user",
})
_MAC_SEPARATORS = re.compile(r"[:\-.\s]")
_HEX12 = re.compile(r"^[0-9a-f]{12}$")
# A name that embeds an IPv4 address (ip-10-0-0-5, dhcp-10-1-2-3, 192-168-1-5) only restates the address.
_EMBEDDED_IPV4 = re.compile(r"(?<![0-9])[0-9]{1,3}[-.][0-9]{1,3}[-.][0-9]{1,3}[-.][0-9]{1,3}(?![0-9])")

# Weights document how strongly each signal identifies one device. They order
# and explain a candidate; they never authorize a merge.
_SIGNAL_WEIGHTS = {
    "same-endpoint-agent": 60,
    "same-hardware-address": 50,
    "same-hostname": 30,
    "same-randomized-hardware-address": 20,
    "same-primary-ip": 10,
}
_SIGNAL_ORDER = tuple(_SIGNAL_WEIGHTS)
_IDENTITY_SIGNALS = frozenset(_SIGNAL_ORDER) - {"same-primary-ip"}


class DetectionCapacityError(Exception):
    """The site holds more assets or candidates than one bounded detection pass accepts."""


@dataclass(frozen=True)
class AssetFacts:
    asset_id: str
    hostname: str | None
    primary_ip: str | None
    mac: str | None
    source_agent_id: str | None
    os: str | None
    platform: str | None
    last_seen_at: datetime | None


@dataclass(frozen=True)
class Signal:
    code: str
    weight: int
    value: str


@dataclass(frozen=True)
class Conflict:
    code: str
    blocking: bool
    values: tuple[str, str]


@dataclass(frozen=True)
class PairEvaluation:
    asset_a: str
    asset_b: str
    signals: tuple[Signal, ...]
    conflicts: tuple[Conflict, ...]
    score: int
    confidence: str
    evidence_digest: str

    @property
    def blocking(self) -> bool:
        return any(conflict.blocking for conflict in self.conflicts)

    @property
    def requires_acknowledgement(self) -> bool:
        return any(not conflict.blocking for conflict in self.conflicts)

    def as_dict(self) -> dict:
        return {
            "signals": [{"code": s.code, "weight": s.weight, "value": s.value} for s in self.signals],
            "conflicts": [{"code": c.code, "blocking": c.blocking, "values": list(c.values)} for c in self.conflicts],
            "score": self.score,
            "confidence": self.confidence,
            "blocking": self.blocking,
            "requires_acknowledgement": self.requires_acknowledgement,
        }


@dataclass(frozen=True)
class Candidate(PairEvaluation):
    candidate_id: str = ""
    site_id: str = ""


def normalize_mac(value: object) -> tuple[str, str] | None:
    """Return (12 lowercase hex digits, "universal" | "local"), or None when unusable as identity."""

    if not isinstance(value, str):
        return None
    compact = _MAC_SEPARATORS.sub("", value.strip().lower())
    if not _HEX12.fullmatch(compact) or compact in {"000000000000", "ffffffffffff"}:
        return None
    first = int(compact[:2], 16)
    if first & 0x01:  # multicast or broadcast: never one device
        return None
    return compact, ("local" if first & 0x02 else "universal")


def _ip(value: object) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if address.is_unspecified or address.is_loopback or address.is_multicast:
        return None
    return address.compressed


def normalize_hostname(value: object) -> str | None:
    """The short lowercase host label, or None for empty, generic, address-like or malformed names."""

    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw or _ip(raw) is not None or normalize_mac(raw) is not None or _EMBEDDED_IPV4.search(raw):
        return None
    label = raw.lower().rstrip(".").split(".", 1)[0]
    if not _HOSTNAME.fullmatch(label) or label in _GENERIC_HOSTNAMES:
        return None
    return label


def _domain(value: object) -> str | None:
    """The lowercase domain of a qualified name, or None when the name is bare or not an identity."""

    if normalize_hostname(value) is None:
        return None
    parts = str(value).strip().lower().rstrip(".").split(".", 1)
    return parts[1][:200] if len(parts) == 2 and parts[1] else None


def _agent(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned if 0 < len(cleaned) <= 160 else None


def _os(value: object) -> str | None:
    return value.strip().lower()[:80] if isinstance(value, str) and value.strip() else None


def _facts(asset: AssetFacts) -> dict:
    mac = normalize_mac(asset.mac)
    return {
        "asset_id": asset.asset_id,
        "agent": _agent(asset.source_agent_id),
        "mac": mac[0] if mac else None,
        "mac_kind": mac[1] if mac else None,
        "hostname": normalize_hostname(asset.hostname),
        "domain": _domain(asset.hostname),
        "ip": _ip(asset.primary_ip),
        "os": _os(asset.os),
    }


def _digest(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def candidate_id(site_id: str, asset_a: str, asset_b: str) -> str:
    low, high = sorted((asset_a, asset_b))
    canonical = "\x00".join((DETECTOR_VERSION, site_id, low, high)).encode("utf-8")
    return "adc_" + hashlib.sha256(canonical).hexdigest()[:32]


def _evaluate(left: dict, right: dict) -> PairEvaluation | None:
    if left["asset_id"] == right["asset_id"]:
        raise ValueError("an asset is not its own duplicate")
    a, b = sorted((left, right), key=lambda facts: facts["asset_id"])
    found: dict[str, str] = {}
    conflicts: list[Conflict] = []
    if a["agent"] and b["agent"]:
        if a["agent"] == b["agent"]:
            found["same-endpoint-agent"] = a["agent"]
        else:
            # Two enrolled endpoint identities are two devices until the agent lifecycle says otherwise.
            conflicts.append(Conflict("distinct-endpoint-agent", True, (a["agent"], b["agent"])))
    if a["mac"] and b["mac"]:
        if a["mac"] == b["mac"]:
            code = "same-hardware-address" if a["mac_kind"] == "universal" else "same-randomized-hardware-address"
            found[code] = a["mac"]
        elif a["mac_kind"] == "universal" and b["mac_kind"] == "universal":
            conflicts.append(Conflict("distinct-hardware-address", False, (a["mac"], b["mac"])))
    if a["hostname"] and b["hostname"]:
        # Short names match only when both domains agree or one side is unqualified.
        domains_differ = bool(a["domain"] and b["domain"] and a["domain"] != b["domain"])
        if a["hostname"] == b["hostname"] and not domains_differ:
            found["same-hostname"] = a["hostname"]
        else:
            full = tuple(h + ("." + d if d else "") for h, d in ((a["hostname"], a["domain"]), (b["hostname"], b["domain"])))
            conflicts.append(Conflict("distinct-hostname", False, full))
    if not _IDENTITY_SIGNALS.intersection(found):
        return None  # an address alone, or nothing at all, is never a candidate
    if a["ip"] and a["ip"] == b["ip"]:
        found["same-primary-ip"] = a["ip"]
    signals = tuple(Signal(code, _SIGNAL_WEIGHTS[code], found[code]) for code in _SIGNAL_ORDER if code in found)
    conflicts.sort(key=lambda conflict: conflict.code)
    score = min(100, sum(signal.weight for signal in signals))
    score = max(1, score - 40 * len(conflicts))
    codes = set(found)
    corroborated = "same-primary-ip" in codes or (a["os"] is not None and a["os"] == b["os"])
    if conflicts:
        confidence = "low"
    elif "same-endpoint-agent" in codes or (
            "same-hardware-address" in codes and codes & {"same-hostname", "same-primary-ip"}):
        confidence = "high"
    elif "same-hardware-address" in codes:
        # A hardware address alone can be a gateway or bridge attributed to several hosts.
        confidence = "medium"
    elif "same-hostname" in codes and corroborated:
        confidence = "medium"
    else:
        confidence = "low"
    digest = _digest({
        "detector": DETECTOR_VERSION,
        "assets": [a, b],
        "signals": [[s.code, s.value] for s in signals],
        "conflicts": [[c.code, list(c.values)] for c in conflicts],
    })
    return PairEvaluation(a["asset_id"], b["asset_id"], signals, tuple(conflicts), score, confidence, digest)


def evaluate_pair(left: AssetFacts, right: AssetFacts) -> PairEvaluation | None:
    """Evaluate one pair. Returns None when the pair has no identity signal."""

    return _evaluate(_facts(left), _facts(right))


def detect_candidates(site_id: str, assets: Iterable[AssetFacts]) -> list[Candidate]:
    """All candidates of one site, sorted by asset pair. Deterministic for the same input set."""

    facts: dict[str, dict] = {}
    for index, asset in enumerate(assets):
        if index >= MAX_SITE_ASSETS:
            raise DetectionCapacityError("too many assets for one detection pass")
        if asset.asset_id in facts:
            raise ValueError("duplicate asset identifier in detection input")
        facts[asset.asset_id] = _facts(asset)
    groups: dict[tuple[str, str], list[str]] = {}
    for asset_id, item in facts.items():
        for kind in ("agent", "mac", "hostname"):
            if item[kind]:
                groups.setdefault((kind, item[kind]), []).append(asset_id)
    pairs: set[tuple[str, str]] = set()
    for members in groups.values():
        # A value shared by many assets is ambiguous (a cloned image, a shared
        # gateway name, a reused adapter) and identifies none of them.
        if len(members) < 2 or len(members) > MAX_GROUP_SIZE:
            continue
        ordered = sorted(members)
        for i, low in enumerate(ordered):
            for high in ordered[i + 1:]:
                pairs.add((low, high))
    candidates: list[Candidate] = []
    for low, high in sorted(pairs):
        evaluation = _evaluate(facts[low], facts[high])
        if evaluation is None:
            continue
        if len(candidates) >= MAX_CANDIDATES:
            raise DetectionCapacityError("too many candidates for one detection pass")
        candidates.append(Candidate(**evaluation.__dict__, candidate_id=candidate_id(site_id, low, high),
                                    site_id=site_id))
    return candidates
