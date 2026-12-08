"""Critical exposure decisions: one explained view of a vulnerability finding.

This module composes facts that already have an authority of their own:

* the finding decision (``oaw.decision.rules.*``) decides the action band;
* the deterministic matcher decides version applicability;
* a reviewed product mapping decides product identity;
* reviewed exposure evidence decides service reachability per boundary;
* the CISA KEV catalog reports exploitation in the wild.

It adds no score and changes no decision. Each factor keeps its own state, so
severity, exploitation probability, public exploit availability, reported
exploitation, reachability and control effectiveness are never merged. Where no
approved evidence exists the factor is ``unknown`` or ``not-sourced`` and is
listed in ``unknowns``; an absence is never read as safety or remediation.

``evaluation_packet`` produces the manual offline comparison packet for one
item: an allowlisted, alias-only projection with a content digest, optionally
blinded so the deterministic conclusion is withheld from the reviewer.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any, Iterable, Mapping, Sequence

from .decisions import band_rank
from .exposure_evidence import DERIVATION_VERSION as EXPOSURE_DERIVATION_VERSION
from .product_identity import REVIEWED_PRODUCT_PREFIX


SCHEMA_VERSION = "oaw.critical-exposure.v1"
PACKET_SCHEMA_VERSION = "oaw.exposure-evaluation-packet.v1"
VULNERABILITY_FINDING_RULES = frozenset(
    {"vulnerable-component", "advisory-identity-uncertain", "component-version-unavailable"}
)
KEV_EVIDENCE_TYPES = frozenset({"kev-prioritization", "kev-prioritization-ransomware"})
# Most exposed first; ``unknown`` is not a ranking position.
EXPOSURE_ORDER = (
    "internet-reachable",
    "externally-reachable",
    "internally-reachable",
    "segmented",
    "not-reachable",
)
_SEVERITY_ORDER = ("critical", "high", "medium", "low", "informational")
_IMPORTANCE_ORDER = ("critical", "high", "standard", "low", "unknown", "not-applicable")
_CONTROL_GAP_VALUES = frozenset({"absent", "degraded", "gap", "missing", "not-installed", "uncovered"})
_CONTROL_PRESENT_VALUES = frozenset({"covered", "healthy", "installed", "present", "protected", "active"})
_CONTROL_FIELDS = ("security_coverage", "coverage_status", "security_tooling_status")

PACKET_QUESTION = (
    "Using only the evidence in this packet: how urgently should this vulnerability be remediated, "
    "what supports that, and what remains unknown?"
)
PACKET_RUBRIC = (
    "evidence-agreement: each claim is supported by a packet field",
    "omissions: material packet evidence the conclusion does not address",
    "unsupported-inference: claims about reachability, exploitation or impact beyond the packet",
    "uncertainty: unknown and not-sourced factors are acknowledged, not treated as safe",
    "recommendation-difference: where the recommended action or urgency differs, and why",
)


def _text(value: Any, limit: int = 160) -> str:
    return str(value or "").strip()[:limit]


def _product_identity(match: Mapping[str, Any]) -> dict[str, Any]:
    identifier = _text(match.get("matched_identifier"), 600)
    if identifier.startswith(REVIEWED_PRODUCT_PREFIX) and match.get("match_status") != "identity-uncertain":
        product, _, mapping_ref = identifier[len(REVIEWED_PRODUCT_PREFIX):].partition("@")
        vendor, _, name = product.partition("/")
        return {"state": "reviewed", "vendor": vendor, "product": name, "mapping_ref": mapping_ref or None}
    if identifier.startswith("pkg:") and match.get("match_status") != "identity-uncertain":
        return {"state": "package-identifier", "vendor": None, "product": identifier, "mapping_ref": None}
    return {"state": "candidate", "vendor": None, "product": None, "mapping_ref": None}


def _asset_exposure(services: Sequence[Mapping[str, Any]]) -> tuple[str, list[str]]:
    """The most exposed established state; unknown unless every service is decided."""

    states = [str(item.get("exposure_state") or "unknown") for item in services]
    if not states:
        return "unknown", ["ASSET_EXPOSURE_EVIDENCE_MISSING"]
    reachable = [state for state in EXPOSURE_ORDER[:3] if state in states]
    if reachable:
        return reachable[0], []
    if "unknown" in states or any(state not in EXPOSURE_ORDER for state in states):
        return "unknown", ["ASSET_EXPOSURE_NOT_ESTABLISHED"]
    return ("segmented" if "segmented" in states else "not-reachable"), []


def _configured_control(asset: Mapping[str, Any]) -> str:
    metadata = asset.get("metadata") or asset.get("metadata_json") or {}
    if not isinstance(metadata, Mapping):
        return "unknown"
    values = {_text(metadata.get(field), 64).lower() for field in _CONTROL_FIELDS} - {""}
    if metadata.get("endpoint_security") is False or values & _CONTROL_GAP_VALUES:
        return "reported-gap"
    if metadata.get("endpoint_security") is True or values & _CONTROL_PRESENT_VALUES:
        return "reported-present"
    return "unknown"


def project_exposure(
    *,
    decision: Mapping[str, Any],
    finding: Mapping[str, Any],
    match: Mapping[str, Any] | None,
    asset: Mapping[str, Any] | None,
    service_exposures: Sequence[Mapping[str, Any]],
    kev_status: Mapping[str, Any] | None,
    as_of: datetime,
) -> dict[str, Any]:
    """One explained critical exposure item from authoritative records.

    ``as_of`` is the cutoff the exposure evidence was read at; the decision,
    match and KEV state are the current server records.
    """

    match = match or {}
    unknowns: list[str] = []
    evidence = [item for item in finding.get("evidence") or [] if isinstance(item, Mapping)]

    identity = _product_identity(match)
    if identity["state"] != "reviewed":
        unknowns.append("PRODUCT_IDENTITY_NOT_REVIEWED")
    observations = [
        value for value in match.get("evidence_ids") or [] if isinstance(value, str) and value.startswith(("cpv_", "cpe_"))
    ]
    if match.get("match_status") in {None, "version-unknown", "insufficient-evidence", "unsupported-comparison"}:
        unknowns.append("VERSION_APPLICABILITY_NOT_ESTABLISHED")

    kev_ids = sorted(_text(item.get("evidence_ref"), 80) for item in evidence if item.get("evidence_type") in KEV_EVIDENCE_TYPES)
    catalog = (kev_status or {}).get("active_catalog") or None
    kev_usable = bool(catalog) and (kev_status or {}).get("freshness") not in {"unavailable", "stale", "unknown"}
    if decision.get("exploitation_status") == "known-exploited" and kev_ids:
        active = {"state": "reported-in-kev", "source": "cisa-kev", "evidence_ids": kev_ids}
    elif kev_usable:
        active = {"state": "not-in-current-kev", "source": "cisa-kev", "evidence_ids": []}
    else:
        active = {"state": "unknown", "source": None, "evidence_ids": []}
        unknowns.append("ACTIVE_EXPLOITATION_UNKNOWN")
    if catalog:
        active["catalog_version"] = _text(catalog.get("catalog_version"), 64) or None
    unknowns.extend(("PUBLIC_EXPLOIT_AVAILABILITY_UNKNOWN", "EXPLOITATION_PROBABILITY_NOT_SOURCED"))

    services = sorted(
        (
            {
                "service_key": _text(item.get("service_key"), 16),
                "exposure_state": _text(item.get("exposure_state"), 32) or "unknown",
                "reason_codes": list(item.get("reason_codes") or [])[:8],
                "evidence_ids": sorted(
                    {
                        value
                        for boundary in item.get("boundaries") or []
                        for value in (boundary.get("evidence_ids") or [])
                        if isinstance(value, str)
                    }
                )[:8],
            }
            for item in service_exposures
        ),
        key=lambda item: item["service_key"],
    )
    asset_exposure, exposure_gaps = _asset_exposure(services)
    unknowns.extend(exposure_gaps)
    unknowns.append("COMPONENT_REACHABILITY_UNKNOWN")

    configured = _configured_control(asset or {})
    if configured == "unknown":
        unknowns.append("CONTROL_CONFIGURATION_UNKNOWN")
    unknowns.append("CONTROL_EFFECTIVENESS_NOT_VALIDATED")

    importance = _text(decision.get("asset_importance"), 32) or "unknown"
    if importance == "unknown":
        unknowns.append("ASSET_IMPORTANCE_UNKNOWN")
    freshness = _text(decision.get("evidence_freshness"), 16) or "unknown"
    if freshness == "stale":
        unknowns.append("EVIDENCE_STALE")
    elif freshness == "unknown":
        unknowns.append("EVIDENCE_FRESHNESS_UNKNOWN")

    fixed = _text(match.get("fixed_version"))
    product_label = (
        f"{identity['vendor']}/{identity['product']}" if identity["state"] == "reviewed" else _text(match.get("component_name"))
    )
    if not decision.get("action_band"):
        action, basis = "No action: the decision is not current.", "decision-not-current"
    elif match.get("match_status") == "affected" and identity["state"] != "candidate" and fixed:
        action = f"Plan and test an upgrade of {product_label} to {fixed} or later; no automatic patching occurs."
        basis = "advisory-fixed-version"
    elif match.get("match_status") == "affected":
        action = "Establish a tested remediation or mitigation from the cited advisory; no fixed version is recorded."
        basis = "advisory-without-fixed-version"
    else:
        action = "Confirm product identity and installed version before planning remediation."
        basis = "applicability-not-established"

    advisory = {
        "advisory_id": _text(match.get("advisory_id"), 80) or None,
        "source": _text(match.get("source"), 80) or None,
        "source_record_id": _text(match.get("source_record_id"), 120) or None,
        "revision": match.get("modified_at"),
        "checksum": _text(match.get("advisory_checksum") or match.get("checksum"), 64) or None,
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "finding_id": _text(decision.get("finding_id"), 40),
        "site_id": _text(decision.get("site_id"), 128),
        "asset_id": _text(decision.get("asset_id") or finding.get("asset_id"), 160) or None,
        "as_of": as_of,
        "decision_evaluated_at": decision.get("evaluated_at"),
        "priority_rank": None,
        "priority_basis": [],
        "decision": {
            "ruleset_version": decision.get("ruleset_version"),
            "decision_rule_id": decision.get("decision_rule_id"),
            "action_band": decision.get("action_band"),
            "urgency": decision.get("urgency"),
            "reason_codes": list(decision.get("reason_codes") or []),
            "verification_required": bool(decision.get("verification_required")),
            "input_digest": decision.get("input_digest"),
            "finding_rule_id": decision.get("finding_rule_id"),
        },
        "software": {
            "component_id": _text(match.get("component_id"), 40) or None,
            "observed_name": _text(match.get("component_name")) or None,
            "observed_publisher": _text(match.get("vendor")) or None,
            "ecosystem": _text(match.get("ecosystem"), 40) or None,
            "installed_version": _text(match.get("installed_version")) or None,
            "product_identity": identity,
            "observation_evidence_ids": observations[:8],
        },
        "applicability": {
            "match_id": _text(match.get("match_id"), 40) or None,
            "match_status": match.get("match_status"),
            "affected_range": _text(match.get("affected_range"), 300) or None,
            "fixed_version": fixed or None,
            "engine_version": match.get("engine_version"),
            "reason_codes": list(match.get("reason_codes") or [])[:16],
            "advisory": advisory,
        },
        "severity": {"level": decision.get("severity"), "cvss": match.get("cvss")},
        "exploitation": {
            "active": active,
            "public_exploit": {"state": "unknown", "reason": "no approved public exploit source"},
            "probability": {"state": "not-sourced", "reason": "no approved exploitation probability source"},
        },
        "exposure": {
            "derivation_version": EXPOSURE_DERIVATION_VERSION,
            "asset_exposure": asset_exposure,
            "services": services,
            "component_reachability": "unknown",
        },
        "controls": {"configured": configured, "effectiveness": "not-validated"},
        "impact": {
            "asset_importance": importance,
            "affected_software": product_label or None,
            "severity": decision.get("severity"),
        },
        "remediation": {"action": action, "basis": basis, "finding_recommendation": finding.get("recommendation")},
        "evidence_freshness": freshness,
        "unknowns": list(dict.fromkeys(unknowns)),
    }


def _rank_key(item: Mapping[str, Any]) -> tuple[Any, ...]:
    decision = item["decision"]
    exposure = item["exposure"]["asset_exposure"]
    severity = item["severity"]["level"]
    importance = item["impact"]["asset_importance"]
    return (
        -band_rank(decision.get("action_band")),
        0 if item["exploitation"]["active"]["state"] == "reported-in-kev" else 1,
        _SEVERITY_ORDER.index(severity) if severity in _SEVERITY_ORDER else len(_SEVERITY_ORDER),
        EXPOSURE_ORDER.index(exposure) if exposure in EXPOSURE_ORDER else len(EXPOSURE_ORDER),
        _IMPORTANCE_ORDER.index(importance) if importance in _IMPORTANCE_ORDER else len(_IMPORTANCE_ORDER),
        item["finding_id"],
    )


def rank_exposures(items: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Order by decision band, then reported exploitation, severity, exposure,
    importance and finding ID. The decision band always dominates; the rest only
    order items within it, and equal items keep a stable order."""

    ranked = []
    for index, item in enumerate(sorted(items, key=_rank_key), start=1):
        decision = item["decision"]
        basis = [f"ACTION_BAND_{str(decision.get('action_band') or 'none').upper().replace('-', '_')}"]
        if item["exploitation"]["active"]["state"] == "reported-in-kev":
            basis.append("EXPLOITATION_REPORTED_IN_KEV")
        basis.append(f"SEVERITY_{str(item['severity']['level'] or 'unknown').upper()}")
        basis.append(f"EXPOSURE_{item['exposure']['asset_exposure'].upper().replace('-', '_')}")
        basis.append(f"ASSET_IMPORTANCE_{item['impact']['asset_importance'].upper().replace('-', '_')}")
        ranked.append({**item, "priority_rank": index, "priority_basis": basis})
    return ranked


def _iso(value: Any) -> Any:
    return value.isoformat() if isinstance(value, datetime) else value


def packet_digest(packet: Mapping[str, Any]) -> str:
    content = {key: value for key, value in packet.items() if key != "content_digest"}
    canonical = json.dumps(content, sort_keys=True, separators=(",", ":"), default=_iso, ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def evaluation_packet(item: Mapping[str, Any], *, blinded: bool) -> dict[str, Any]:
    """An allowlisted offline comparison packet for one ranked item.

    Only the fields named here leave the product. Site, asset, finding and
    evidence identifiers become packet-local aliases; host, user, network and
    observed publisher values, free text and mapping internals are excluded.
    """

    aliases: dict[str, str] = {}

    def alias(kind: str, value: Any) -> str | None:
        if not value:
            return None
        key = f"{kind}:{value}"
        if key not in aliases:
            aliases[key] = f"{kind}-{sum(1 for existing in aliases if existing.startswith(kind + ':')) + 1}"
        return aliases[key]

    software = item["software"]
    identity = software["product_identity"]
    applicability = item["applicability"]
    advisory = applicability["advisory"]
    packet: dict[str, Any] = {
        "schema_version": PACKET_SCHEMA_VERSION,
        "blinded": blinded,
        "as_of": _iso(item["as_of"]),
        "policy": {
            "critical_exposure": SCHEMA_VERSION,
            "decision_ruleset": item["decision"]["ruleset_version"],
            "matcher": applicability["engine_version"],
            "exposure_derivation": item["exposure"]["derivation_version"],
        },
        "question": PACKET_QUESTION,
        "subject": {
            "site": alias("site", item["site_id"]),
            "asset": alias("asset", item["asset_id"]),
            "finding": alias("finding", item["finding_id"]),
        },
        "software": {
            "identity_state": identity["state"],
            "canonical_product": (
                f"{identity['vendor']}/{identity['product']}" if identity["state"] == "reviewed" else None
            ),
            "ecosystem": software["ecosystem"],
            "installed_version": software["installed_version"],
            "observation_evidence": [alias("evidence", value) for value in software["observation_evidence_ids"]],
        },
        "applicability": {
            "status": applicability["match_status"],
            "affected_range": applicability["affected_range"],
            "fixed_version": applicability["fixed_version"],
            "advisory_source": advisory["source"],
            "advisory_record": advisory["source_record_id"],
            "advisory_revision": _iso(advisory["revision"]),
            "advisory_checksum": advisory["checksum"],
        },
        "severity": dict(item["severity"]),
        "exploitation": {
            "active": {
                "state": item["exploitation"]["active"]["state"],
                "source": item["exploitation"]["active"]["source"],
                "evidence": [alias("evidence", value) for value in item["exploitation"]["active"]["evidence_ids"]],
            },
            "public_exploit": item["exploitation"]["public_exploit"]["state"],
            "probability": item["exploitation"]["probability"]["state"],
        },
        "exposure": {
            "asset_exposure": item["exposure"]["asset_exposure"],
            "component_reachability": item["exposure"]["component_reachability"],
            "services": [
                {
                    "service": service["service_key"],
                    "state": service["exposure_state"],
                    "evidence": [alias("evidence", value) for value in service["evidence_ids"]],
                }
                for service in item["exposure"]["services"]
            ],
        },
        "controls": dict(item["controls"]),
        "impact": {"asset_importance": item["impact"]["asset_importance"], "severity": item["impact"]["severity"]},
        "evidence_freshness": item["evidence_freshness"],
        "unknowns": list(item["unknowns"]),
        "rubric": list(PACKET_RUBRIC),
    }
    if not blinded:
        packet["decision"] = {
            "action_band": item["decision"]["action_band"],
            "urgency": item["decision"]["urgency"],
            "reason_codes": list(item["decision"]["reason_codes"]),
            "priority_rank": item["priority_rank"],
            "priority_basis": list(item["priority_basis"]),
            "recommended_action_basis": item["remediation"]["basis"],
        }
    packet["content_digest"] = packet_digest(packet)
    return packet
