"""Critical exposure decisions: one explained view of a vulnerability finding.

This module composes facts that already have an authority of their own:

* the finding decision (``oaw.decision.rules.*``) decides the action band;
* the deterministic matcher decides version applicability;
* a reviewed product mapping decides product identity;
* reviewed exposure evidence decides service reachability per boundary;
* the active KEV catalog reports exploitation in the wild, checked by exact
  CVE alias of the advisory, independently of the applicability verdict.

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
import re
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Sequence

from .advisory_catalog import MAX_EXACT_VERSIONS, MAX_FIXED_VERSIONS, MAX_RANGES
from .component_intelligence import normalized_token, purl_identity
from .decisions import band_rank
from .exposure_evidence import DERIVATION_VERSION as EXPOSURE_DERIVATION_VERSION
from .kev_catalog import normalize_cve
from .product_identity import REVIEWED_PRODUCT_PREFIX
from .vulnerability_matching import _constraint_applies, _range_description


SCHEMA_VERSION = "oaw.critical-exposure.v1"
PACKET_SCHEMA_VERSION = "oaw.exposure-evaluation-packet.v1"
VULNERABILITY_FINDING_RULES = frozenset(
    {"vulnerable-component", "advisory-identity-uncertain", "component-version-unavailable"}
)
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
# Every permitted alias is checked before a negative; an advisory with more
# CVE aliases than this can never be reported as absent from the catalog.
MAX_CVE_ALIASES = 32
# Declared criteria are carried up to the catalog's own maxima; anything
# beyond them is marked incomplete rather than silently dropped.
_DECLARED_LIMITS = {"exact_versions": MAX_EXACT_VERSIONS, "fixed_versions": MAX_FIXED_VERSIONS, "ranges": MAX_RANGES}
_CANDIDATE_PRODUCT_PREFIX = "reviewed-product-candidate:"
# Inputs without history: the projection is only coherent when none was
# recorded after the cutoff. Exposure evidence is read as of the cutoff.
HISTORICAL_RECONSTRUCTION = "exposure-evidence-only"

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


def _asset_exposure(services: Sequence[Mapping[str, Any]], *, complete: bool = True) -> tuple[str, list[str]]:
    """The most exposed established state; unknown unless every service is decided.

    A partial service read can establish the most exposed state only when it
    already found internet reachability; anything else could be outranked by
    an unread service, so it stays unknown.
    """

    states = [str(item.get("exposure_state") or "unknown") for item in services]
    if not complete:
        if EXPOSURE_ORDER[0] in states:
            return EXPOSURE_ORDER[0], ["ASSET_EXPOSURE_EVIDENCE_PARTIAL"]
        return "unknown", ["ASSET_EXPOSURE_EVIDENCE_PARTIAL"]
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


def _controls_time(asset: Mapping[str, Any] | None) -> dict[str, Any]:
    """When the server held the asset state the controls are read from.

    The sender's observation time can precede the server's receipt, so the
    state counts as recorded only once both have passed: the later of the
    two. Without either time it cannot be placed at all.
    """

    asset = asset or {}
    observed = _moment(asset.get("last_seen_at") or asset.get("observed_at"))
    received = _moment(asset.get("updated_at"))
    recorded = None if received is None or observed is None else max(received, observed)
    return {"recorded_at": recorded, "observed_at": observed, "received_at": received, "version": None}


def _moment(value: Any) -> datetime | None:
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def cve_aliases(match: Mapping[str, Any]) -> list[str]:
    """Every exact CVE alias of the advisory, the only linkage to the KEV catalog.

    The list is not truncated: callers check the first ``MAX_CVE_ALIASES`` and
    treat any beyond as unchecked.
    """

    values = set()
    for alias in match.get("aliases") or []:
        if isinstance(alias, str):
            try:
                values.add(normalize_cve(alias))
            except ValueError:
                continue
    return sorted(values)


def permitted_cve_aliases(match: Mapping[str, Any]) -> list[str]:
    """The aliases a membership read checks: the first ``MAX_CVE_ALIASES`` in order."""

    return cve_aliases(match)[:MAX_CVE_ALIASES]


def _row_identity(match: Mapping[str, Any], row: Mapping[str, Any]) -> bool:
    """Whether an affected entry names the product the match's identity basis names.

    The basis is the matched identifier (a reviewed or candidate product, or a
    package identifier) or else the observed name and vendor. None of it
    depends on which entry won or on the version comparison.
    """

    if normalized_token(match.get("ecosystem"), limit=40) != normalized_token(row.get("ecosystem"), limit=40):
        return False
    identifier = str(match.get("matched_identifier") or "")
    row_purl = purl_identity(row.get("canonical_identifier"))
    for prefix in (REVIEWED_PRODUCT_PREFIX, _CANDIDATE_PRODUCT_PREFIX):
        if identifier.startswith(prefix):
            vendor, _, product = identifier[len(prefix):].partition("@")[0].partition("/")
            return (
                not row_purl
                and normalized_token(vendor, limit=160) == normalized_token(row.get("vendor"), limit=160) != ""
                and normalized_token(product) == normalized_token(row.get("normalized_name"))
            )
    if identifier.startswith("pkg:"):
        return bool(row_purl) and purl_identity(identifier) == row_purl
    name = normalized_token(match.get("normalized_name") or match.get("component_name"))
    row_vendor = normalized_token(row.get("vendor"), limit=160)
    return (
        bool(name)
        and name == normalized_token(row.get("normalized_name"))
        and (not row_vendor or row_vendor == normalized_token(match.get("vendor"), limit=160))
    )


def select_declared_criteria(
    match: Mapping[str, Any] | None, rows: Sequence[Mapping[str, Any]], *, asset_platform: Any
) -> dict[str, Any]:
    """The one affected entry of the match's advisory that applies to this software, chosen without the verdict.

    An entry applies when it names the same product (see ``_row_identity``)
    and its platform and architecture constraints admit the asset. An entry
    whose constraint cannot be checked, because the platform or architecture
    is not known, is undetermined. Exactly one applicable entry and none
    undetermined gives its declared criteria; several, or any undetermined,
    give ``ambiguous`` and the criteria are withheld; none gives
    ``unavailable``. The entry the match chose is never consulted, because
    that choice follows the match outcome.
    """

    if not match:
        return {"state": "unavailable"}
    advisory_id = str(match.get("advisory_id") or "")
    eligible: list[Mapping[str, Any]] = []
    undetermined = False
    for row in rows:
        if str(row.get("advisory_id") or "") != advisory_id or not _row_identity(match, row):
            continue
        applies = True
        for actual, allowed in ((asset_platform, row.get("platforms")), (match.get("architecture"), row.get("architectures"))):
            allowed = [str(value) for value in allowed] if isinstance(allowed, list) else []
            if not allowed:
                continue
            if not normalized_token(actual, limit=80):
                undetermined = True
                applies = False
            elif not _constraint_applies(actual, allowed):
                applies = False
        if applies:
            eligible.append(row)
    if len(eligible) == 1 and not undetermined:
        return {**eligible[0], "state": "declared"}
    if eligible or undetermined:
        return {"state": "ambiguous"}
    return {"state": "unavailable"}


def _declared(row: Mapping[str, Any] | None) -> dict[str, Any]:
    """The version criteria the advisory declares for the selected affected entry.

    They come from the advisory record, never from the match, so they do not
    vary with the applicability outcome. Values are kept up to the catalog
    maxima; ``complete`` is False when an entry holds more than that.
    """

    state = row.get("state") if isinstance(row, Mapping) else None
    if not isinstance(row, Mapping) or state in {"unavailable", "ambiguous"}:
        return {"state": state if state == "ambiguous" else "unavailable", "exact_versions": [],
                "fixed_versions": [], "ranges": [], "complete": True}
    complete = row.get("complete") is not False

    def bounded(key: str) -> list[Any]:
        nonlocal complete
        items = row.get(key)
        items = items if isinstance(items, list) else []
        if len(items) > _DECLARED_LIMITS[key]:
            complete = False
        return items[: _DECLARED_LIMITS[key]]

    exact = [str(value) for value in bounded("exact_versions") if isinstance(value, str)]
    fixed = [str(value) for value in bounded("fixed_versions") if isinstance(value, str)]
    ranges = []
    for item in bounded("ranges"):
        if isinstance(item, Mapping):
            ranges.append(
                {
                    key: item.get(key)
                    for key in (
                        "introduced", "introduced_unbounded", "introduced_inclusive", "fixed", "fixed_inclusive",
                        "last_affected", "last_affected_inclusive",
                    )
                    if item.get(key) is not None
                }
            )
    return {"state": "declared", "exact_versions": exact, "fixed_versions": fixed, "ranges": ranges,
            "complete": complete}


def _exploitation(
    decision: Mapping[str, Any],
    match: Mapping[str, Any],
    kev_catalog: Mapping[str, Any] | None,
    kev_records: Mapping[str, Any] | None,
) -> tuple[dict[str, Any], list[str]]:
    """Reported exploitation from verified catalog membership.

    A negative needs an available, non-stale catalog, at least one exact CVE
    alias, and a lookup of every alias. Disagreement with the decision's own
    KEV evidence (a catalog rotation before reevaluation) is reported.
    """

    catalog = (kev_catalog or {}).get("active_catalog") or None
    freshness = _text((kev_catalog or {}).get("freshness"), 16) or "unavailable"
    every_alias = cve_aliases(match)
    aliases = every_alias[:MAX_CVE_ALIASES]
    beyond_limit = len(every_alias) > MAX_CVE_ALIASES
    records = kev_records or {}
    codes: list[str] = []
    listed: list[str] = []
    if not catalog:
        state = "unavailable"
        codes += ["ACTIVE_EXPLOITATION_UNKNOWN", "KEV_CATALOG_UNAVAILABLE"]
    elif not aliases:
        state = "unknown"
        codes += ["ACTIVE_EXPLOITATION_UNKNOWN", "ADVISORY_KEV_LINKAGE_MISSING"]
    else:
        listed = sorted(
            {
                _text(record.get("kev_record_id"), 80)
                for alias in aliases
                if isinstance((record := records.get(alias)), Mapping) and record.get("kev_record_id")
            }
        )
        if listed:
            state = "reported-in-kev"
            if freshness == "stale":
                codes.append("KEV_CATALOG_STALE")
        elif any(alias not in records for alias in aliases):
            state = "unknown"
            codes.append("ACTIVE_EXPLOITATION_UNKNOWN")
        elif beyond_limit:
            state = "unknown"
            codes += ["ACTIVE_EXPLOITATION_UNKNOWN", "ADVISORY_ALIAS_LIMIT_EXCEEDED"]
        elif freshness == "stale":
            state = "stale"
            codes += ["ACTIVE_EXPLOITATION_UNKNOWN", "KEV_CATALOG_STALE"]
        else:
            state = "not-in-current-kev"
    consistent = None
    if state in {"reported-in-kev", "not-in-current-kev"}:
        consistent = (decision.get("exploitation_status") == "known-exploited") == (state == "reported-in-kev")
        if not consistent:
            codes.append("DECISION_REEVALUATION_PENDING")
    active = {
        "state": state,
        "source": "cisa-kev" if catalog else None,
        "evidence_ids": listed,
        "checked_aliases": aliases if catalog else [],
        "catalog_version": _text((catalog or {}).get("catalog_version"), 64) or None,
        "catalog_freshness": freshness,
        "decision_consistent": consistent,
    }
    return active, codes


def project_exposure(
    *,
    decision: Mapping[str, Any],
    finding: Mapping[str, Any],
    match: Mapping[str, Any] | None,
    asset: Mapping[str, Any] | None,
    service_exposures: Sequence[Mapping[str, Any]],
    kev_catalog: Mapping[str, Any] | None,
    kev_records: Mapping[str, Any] | None,
    as_of: datetime,
    services_complete: bool = True,
    declared_criteria: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """One explained critical exposure item from authoritative records.

    Only exposure evidence is read as of ``as_of``. The decision, match, KEV
    catalog and asset are current records; ``temporal`` names the time and
    version that governs each, lists as ``conflicts`` any recorded after the
    cutoff, and as ``unverifiable`` any whose time cannot be established. In
    either case the item would not be a coherent snapshot of the cutoff.
    """

    has_match = bool(match)
    match = match or {}
    unknowns: list[str] = []
    criteria = _declared(declared_criteria)
    if criteria["state"] == "ambiguous":
        unknowns.append("ADVISORY_CRITERIA_SELECTION_AMBIGUOUS")
    elif criteria["state"] != "declared":
        unknowns.append("ADVISORY_VERSION_CRITERIA_UNAVAILABLE")
    if not criteria["complete"]:
        unknowns.append("ADVISORY_CRITERIA_INCOMPLETE")

    identity = _product_identity(match)
    if identity["state"] != "reviewed":
        unknowns.append("PRODUCT_IDENTITY_NOT_REVIEWED")
    observations = [
        value for value in match.get("evidence_ids") or [] if isinstance(value, str) and value.startswith(("cpv_", "cpe_"))
    ]
    if match.get("match_status") in {None, "version-unknown", "insufficient-evidence", "unsupported-comparison"}:
        unknowns.append("VERSION_APPLICABILITY_NOT_ESTABLISHED")

    active, exploitation_codes = _exploitation(decision, match, kev_catalog, kev_records)
    unknowns.extend(exploitation_codes)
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
    asset_exposure, exposure_gaps = _asset_exposure(services, complete=services_complete)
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
    catalog = (kev_catalog or {}).get("active_catalog") or {}
    inputs = {
        "decision": {"recorded_at": _moment(decision.get("evaluated_at")), "version": decision.get("ruleset_version")},
        "applicability": {
            "recorded_at": _moment(match.get("evaluated_at")),
            "version": match.get("engine_version"),
            "advisory_revision": _moment(match.get("modified_at")),
        },
        "exploitation": {
            "recorded_at": _moment((kev_catalog or {}).get("activated_at")),
            "version": _text(catalog.get("catalog_version"), 64) or None,
            "released_at": _moment(catalog.get("catalog_date_released")),
        },
        "exposure": {"recorded_at": None, "cutoff": as_of, "version": EXPOSURE_DERIVATION_VERSION},
        "controls": _controls_time(asset),
    }
    conflicts = sorted(
        name for name, value in inputs.items() if value["recorded_at"] is not None and value["recorded_at"] > as_of
    )
    # Present records whose time cannot be established; exposure evidence is
    # read as of the cutoff and needs none.
    present = {"decision": True, "applicability": has_match, "exploitation": bool(catalog), "controls": True}
    unverifiable = sorted(
        name for name, required in present.items() if required and inputs[name]["recorded_at"] is None
    )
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
            # The identity the matched identifier names, independent of the match outcome.
            "identifier_identity": _product_identity({"matched_identifier": match.get("matched_identifier")}),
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
            "declared_criteria": criteria,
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
            "services_complete": services_complete,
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
        "temporal": {
            "as_of": as_of,
            "historical_reconstruction": HISTORICAL_RECONSTRUCTION,
            "inputs": inputs,
            "conflicts": conflicts,
            "unverifiable": unverifiable,
        },
        "ranking": {"complete": True},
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


def rank_exposures(items: Iterable[Mapping[str, Any]], *, complete: bool = True) -> list[dict[str, Any]]:
    """Order by decision band, then reported exploitation, severity, exposure,
    importance and finding ID. The decision band always dominates; the rest only
    order items within it, and equal items keep a stable order.

    ``complete`` says whether ``items`` are every eligible item of the site.
    Without that, positions are not global ranks and ``priority_rank`` is None.
    """

    ranked = []
    for index, item in enumerate(sorted(items, key=_rank_key), start=1):
        decision = item["decision"]
        basis = [f"ACTION_BAND_{str(decision.get('action_band') or 'none').upper().replace('-', '_')}"]
        if item["exploitation"]["active"]["state"] == "reported-in-kev":
            basis.append("EXPLOITATION_REPORTED_IN_KEV")
        basis.append(f"SEVERITY_{str(item['severity']['level'] or 'unknown').upper()}")
        basis.append(f"EXPOSURE_{item['exposure']['asset_exposure'].upper().replace('-', '_')}")
        basis.append(f"ASSET_IMPORTANCE_{item['impact']['asset_importance'].upper().replace('-', '_')}")
        ranked.append(
            {
                **item,
                "priority_rank": index if complete else None,
                "priority_basis": basis,
                "ranking": {"complete": complete},
            }
        )
    return ranked


def _iso(value: Any) -> Any:
    return value.isoformat() if isinstance(value, datetime) else value


def packet_digest(packet: Mapping[str, Any]) -> str:
    content = {key: value for key, value in packet.items() if key != "content_digest"}
    canonical = json.dumps(content, sort_keys=True, separators=(",", ":"), default=_iso, ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# Every exported string must match its pattern or vocabulary; anything else is
# withheld, recorded by path in ``withheld`` and marked PACKET_VALUE_WITHHELD.
_PATTERNS = {
    "ecosystem": re.compile(r"^[a-z0-9][a-z0-9._-]{0,39}$"),
    "product": re.compile(r"^[a-z0-9][a-z0-9._+~-]{0,79}/[a-z0-9][a-z0-9._+~-]{0,79}$"),
    "version": re.compile(r"^[0-9][0-9A-Za-z.+~_-]{0,63}$"),
    "range": re.compile(r"^[0-9A-Za-z.,<>=!~^*+_ -]{1,300}$"),
    "source": re.compile(r"^[a-z0-9][a-z0-9._-]{0,79}$"),
    "record": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,119}$"),
    "checksum": re.compile(r"^[0-9a-f]{64}$"),
    "service": re.compile(r"^(tcp|udp)/[0-9]{1,5}$"),
    "policy": re.compile(r"^oaw\.[a-z0-9.-]{1,80}$"),
    "code": re.compile(r"^[A-Z0-9_]{1,64}$"),
}
_PUBLIC_RELEASE = re.compile(r"^[0-9]{1,9}(?:\.[0-9]{1,9}){0,5}")
_VOCABULARY = {
    "identity": {"reviewed", "package-identifier", "candidate"},
    "status": {
        "affected", "not-affected", "fixed", "version-unknown", "identity-uncertain",
        "unsupported-comparison", "insufficient-evidence", "advisory-withdrawn",
    },
    "severity": set(_SEVERITY_ORDER) | {"unknown"},
    "exploitation": {"reported-in-kev", "not-in-current-kev", "stale", "unavailable", "unknown"},
    "exposure": set(EXPOSURE_ORDER) | {"unknown"},
    "configured": {"reported-gap", "reported-present", "unknown"},
    "effectiveness": {"not-validated"},
    "freshness": {"fresh", "aging", "stale", "unknown"},
    "importance": set(_IMPORTANCE_ORDER),
}
# Codes that restate the deterministic conclusion; a blinded packet omits them.
# Product identity review is restated from the matched identifier alone.
_CONCLUSION_CODES = frozenset(
    {"VERSION_APPLICABILITY_NOT_ESTABLISHED", "DECISION_REEVALUATION_PENDING", "PRODUCT_IDENTITY_NOT_REVIEWED"}
)
_RANGE_BOUNDS = ("introduced", "fixed", "last_affected")


def _release_segments(value: str) -> list[str] | None:
    release = _PUBLIC_RELEASE.match(value)
    return release.group(0).split(".") if release else None


def evaluation_packet(item: Mapping[str, Any], *, blinded: bool) -> dict[str, Any]:
    """An allowlisted offline comparison packet for one ranked item.

    Keys and values are both allowlisted. Site, asset, finding and evidence
    identifiers become packet-local aliases; host, user, network and observed
    publisher values, free text and mapping internals are excluded. Version
    criteria are the advisory's declared criteria, independent of the match
    outcome; the installed version is kept only to their precision, and any
    finer annotation is withheld. ``blinded`` omits the applicability verdict,
    the decision and every code that restates them, and names the identity of
    the matched identifier. The digest covers exactly the delivered JSON.
    """

    aliases: dict[str, str] = {}
    withheld: list[str] = []

    def alias(kind: str, value: Any) -> str | None:
        if not value:
            return None
        key = f"{kind}:{value}"
        if key not in aliases:
            aliases[key] = f"{kind}-{sum(1 for existing in aliases if existing.startswith(kind + ':')) + 1}"
        return aliases[key]

    def safe(path: str, value: Any, kind: str) -> Any:
        if value is None:
            return None
        text = value if isinstance(value, str) else None
        if kind in _PATTERNS:
            if text is not None and _PATTERNS[kind].fullmatch(text):
                return text
        elif text in _VOCABULARY[kind]:
            return text
        if path not in withheld:
            withheld.append(path)
        return None

    def number(path: str, value: Any) -> float | None:
        if value is None:
            return None
        if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 <= value <= 10:
            return float(value)
        withheld.append(path)
        return None

    software = item["software"]
    # A blinded packet names the identity the matched identifier declares, so
    # it does not restate an identity verdict of the match.
    identity = software.get("identifier_identity") if blinded else software["product_identity"]
    identity = identity or {"state": "candidate", "vendor": None, "product": None}
    applicability = item["applicability"]
    advisory = applicability["advisory"]

    # Version criteria come from the declared advisory, never from the match.
    declared = _declared(applicability.get("declared_criteria"))

    def versions(path: str, values: Sequence[str]) -> list[str]:
        kept = [value for value in values if _PATTERNS["version"].fullmatch(value)]
        if len(kept) != len(values) and path not in withheld:
            withheld.append(path)
        return kept

    exact = versions("applicability.version_criteria.exact_versions", declared["exact_versions"])
    fixed = versions("applicability.version_criteria.fixed_versions", declared["fixed_versions"])
    ranges: list[str] = []
    bounds: list[str] = []
    for version_range in declared["ranges"]:
        values = [str(version_range[key]) for key in _RANGE_BOUNDS if version_range.get(key) is not None]
        description = _range_description(version_range)
        if values and all(_PATTERNS["version"].fullmatch(value) for value in values) and _PATTERNS["range"].fullmatch(
            description
        ):
            ranges.append(description)
            bounds.extend(values)
        elif "applicability.version_criteria.ranges" not in withheld:
            withheld.append("applicability.version_criteria.ranges")

    # The installed version is exported only to the precision the advisory
    # declares; anything finer (an annotation or a private build number) is
    # withheld and marked. Without declared public versions it stays unknown.
    declared_segments = [segments for value in (*exact, *fixed, *bounds) if (segments := _release_segments(value))]
    precision = max((len(segments) for segments in declared_segments), default=0)
    installed = software["installed_version"]
    qualifier = None
    if installed is not None:
        segments = _release_segments(str(installed))
        public = ".".join(segments[:precision]) if segments and precision else None
        if public != installed:
            withheld.append("software.installed_version")
            installed, qualifier = public, "withheld"

    observations = [alias("evidence", value) for value in software["observation_evidence_ids"]]
    services = []
    for service in item["exposure"]["services"]:
        services.append(
            {
                "service": safe("exposure.services.service", service["service_key"], "service"),
                "state": safe("exposure.services.state", service["exposure_state"], "exposure"),
                "evidence": [alias("evidence", value) for value in service["evidence_ids"]],
            }
        )

    packet: dict[str, Any] = {
        "schema_version": PACKET_SCHEMA_VERSION,
        "blinded": blinded,
        "as_of": _iso(item["as_of"]),
        "policy": {
            "critical_exposure": SCHEMA_VERSION,
            "decision_ruleset": safe("policy.decision_ruleset", item["decision"]["ruleset_version"], "policy"),
            "matcher": safe("policy.matcher", applicability["engine_version"], "policy"),
            "exposure_derivation": safe("policy.exposure_derivation", item["exposure"]["derivation_version"], "policy"),
        },
        "question": PACKET_QUESTION,
        "subject": {
            "site": alias("site", item["site_id"]),
            "asset": alias("asset", item["asset_id"]),
            "finding": alias("finding", item["finding_id"]),
        },
        "software": {
            "identity_state": safe("software.identity_state", identity["state"], "identity"),
            "canonical_product": (
                safe("software.canonical_product", f"{identity['vendor']}/{identity['product']}", "product")
                if identity["state"] == "reviewed"
                else None
            ),
            "ecosystem": safe("software.ecosystem", software["ecosystem"], "ecosystem"),
            "installed_version": installed,
            "installed_version_qualifier": qualifier,
            "observation_evidence": observations,
        },
        "applicability": {
            "version_criteria": {
                "state": declared["state"],
                "exact_versions": exact,
                "fixed_versions": fixed,
                "ranges": ranges,
                "complete": declared["complete"],
            },
            "advisory_source": safe("applicability.advisory_source", advisory["source"], "source"),
            "advisory_record": safe("applicability.advisory_record", advisory["source_record_id"], "record"),
            "advisory_revision": _iso(advisory["revision"]),
            "advisory_checksum": safe("applicability.advisory_checksum", advisory["checksum"], "checksum"),
        },
        "severity": {
            "level": safe("severity.level", item["severity"]["level"], "severity"),
            "cvss": number("severity.cvss", item["severity"]["cvss"]),
        },
        "exploitation": {
            "active": {
                "state": safe("exploitation.active.state", item["exploitation"]["active"]["state"], "exploitation"),
                "source": safe("exploitation.active.source", item["exploitation"]["active"]["source"], "source"),
                "evidence": [alias("evidence", value) for value in item["exploitation"]["active"]["evidence_ids"]],
            },
            "public_exploit": item["exploitation"]["public_exploit"]["state"],
            "probability": item["exploitation"]["probability"]["state"],
        },
        "exposure": {
            "asset_exposure": safe("exposure.asset_exposure", item["exposure"]["asset_exposure"], "exposure"),
            "component_reachability": item["exposure"]["component_reachability"],
            "services": services,
        },
        "controls": {
            "configured": safe("controls.configured", item["controls"]["configured"], "configured"),
            "effectiveness": safe("controls.effectiveness", item["controls"]["effectiveness"], "effectiveness"),
        },
        "impact": {
            "asset_importance": safe("impact.asset_importance", item["impact"]["asset_importance"], "importance"),
            "severity": safe("impact.severity", item["impact"]["severity"], "severity"),
        },
        "evidence_freshness": safe("evidence_freshness", item["evidence_freshness"], "freshness"),
        "rubric": list(PACKET_RUBRIC),
    }
    if not blinded:
        packet["applicability"]["status"] = safe("applicability.status", applicability["match_status"], "status")
        packet["decision"] = {
            "action_band": item["decision"]["action_band"],
            "urgency": item["decision"]["urgency"],
            "reason_codes": [value for value in item["decision"]["reason_codes"] if _PATTERNS["code"].fullmatch(str(value))],
            "priority_rank": item["priority_rank"],
            "priority_basis": list(item["priority_basis"]),
            "recommended_action_basis": item["remediation"]["basis"],
        }
    unknowns = [
        value
        for value in item["unknowns"]
        if _PATTERNS["code"].fullmatch(str(value)) and not (blinded and value in _CONCLUSION_CODES)
    ]
    if blinded and identity["state"] != "reviewed":
        unknowns.append("PRODUCT_IDENTITY_NOT_REVIEWED")
    if withheld:
        unknowns.append("PACKET_VALUE_WITHHELD")
    packet["unknowns"] = unknowns
    packet["withheld"] = withheld
    delivered = json.loads(json.dumps(packet, default=_iso, ensure_ascii=True))
    delivered["content_digest"] = packet_digest(delivered)
    return delivered
