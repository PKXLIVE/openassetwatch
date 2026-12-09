"""Critical exposure decisions: one explained view of a vulnerability finding.

This module composes facts that already have an authority of their own:

* the finding decision (``oaw.decision.rules.*``) decides the action band;
* the deterministic matcher decides version applicability, and its
  evaluation history records the advisory revision and the component identity
  basis each evaluation used;
* a reviewed product mapping decides product identity;
* reviewed exposure evidence decides service reachability per boundary;
* the active KEV catalog reports exploitation in the wild, checked by exact
  CVE alias of the advisory, independently of the applicability verdict.

Advisory-derived evidence (declared criteria, CVE aliases, CVSS, source
revision) is used only when the advisory entries read carry the checksum the
stored match evaluated (``bind_advisory_evidence``); otherwise it is reported
pending reevaluation or unavailable, never taken from a newer revision.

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
from .component_intelligence import normalized_token
from .decisions import band_rank
from .exposure_evidence import DERIVATION_VERSION as EXPOSURE_DERIVATION_VERSION
from .kev_catalog import normalize_cve
from .product_identity import REVIEWED_PRODUCT_PREFIX
from .vulnerability_matching import (
    _constraint_applies,
    _range_description,
    entry_identity,
    observation_freshness as component_observation_freshness,
    valid_identity_basis,
)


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
# Criteria states that carry no values.
_WITHHELD_CRITERIA = frozenset({"unavailable", "ambiguous", "pending"})
EVIDENCE_STATES = ("verified", "pending-reevaluation", "unavailable")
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


def basis_identity(basis: Mapping[str, Any] | None) -> dict[str, Any]:
    """The product identity of a recorded identity basis, independent of any entry or outcome.

    A current reviewed mapping gives ``reviewed``; otherwise an exact package
    identifier gives ``package-identifier``; anything else (withdrawn,
    conflicted or no mapping, no identifier, or no recorded basis) is an
    unresolved ``candidate`` and names no product.
    """

    basis = basis if valid_identity_basis(basis) else None
    mapping = basis.get("mapping") if isinstance(basis, Mapping) else None
    reviewed = mapping.get("reviewed_product") if isinstance(mapping, Mapping) else None
    if isinstance(reviewed, Mapping) and reviewed.get("vendor") and reviewed.get("product"):
        return {"state": "reviewed", "vendor": _text(reviewed.get("vendor"), 80),
                "product": _text(reviewed.get("product"), 80), "mapping_ref": _text(reviewed.get("mapping_ref"), 80)}
    if isinstance(basis, Mapping) and str(basis.get("canonical_identifier") or "").startswith("pkg:"):
        return {"state": "package-identifier", "vendor": None, "product": _text(basis["canonical_identifier"], 600),
                "mapping_ref": None}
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


def select_declared_criteria(basis: Mapping[str, Any] | None, rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """The one affected entry that names this software, chosen from the recorded identity basis alone.

    ``basis`` is the component identity basis the stored match was evaluated
    with and ``rows`` the entries of the verified advisory revision. Entries
    that name the component with an established identity (reviewed product,
    exact package identifier) are preferred; only without any are entries
    that name it uncertainly (by name, or by a product whose mapping is not
    current) considered. Within that tier an entry applies when every
    platform and architecture constraint admits the asset; one constraint
    that excludes it excludes it even when another cannot be checked, and an
    entry with a constraint that cannot be checked and none that excludes it
    is undetermined. Exactly one applicable entry and none undetermined gives
    ``declared``; several, or any undetermined, give ``ambiguous``; none gives
    ``unavailable``. ``uncertain_entries`` reports that an entry not excluded
    names the software only uncertainly: beside an established one, or as
    the only kind (including after every established entry was excluded).
    Neither the entry the match chose nor its outcome is consulted.
    """

    if not valid_identity_basis(basis):
        return {"state": "unavailable", "uncertain_entries": False}
    tiers: dict[str, list[tuple[Mapping[str, Any], str]]] = {"established": [], "uncertain": []}
    for row in rows:
        identity = entry_identity(basis, row)
        if identity == "none":
            continue
        decided = "applies"
        for actual, allowed in (
            (basis.get("asset_platform"), row.get("platforms")),
            (basis.get("architecture"), row.get("architectures")),
        ):
            allowed = [str(value) for value in allowed] if isinstance(allowed, list) else []
            if not allowed:
                continue
            if not normalized_token(actual, limit=80):
                decided = "undetermined" if decided == "applies" else decided
            elif not _constraint_applies(actual, allowed):
                decided = "excluded"
        if decided != "excluded":
            tiers[identity].append((row, decided))
    candidates = tiers["established"] or tiers["uncertain"]
    uncertain_entries = bool(tiers["uncertain"])
    applicable = [row for row, decided in candidates if decided == "applies"]
    undetermined = any(decided == "undetermined" for _, decided in candidates)
    if len(applicable) == 1 and not undetermined:
        return {**applicable[0], "state": "declared", "uncertain_entries": uncertain_entries}
    if candidates:
        return {"state": "ambiguous", "uncertain_entries": uncertain_entries}
    return {"state": "unavailable", "uncertain_entries": False}


_REVISION_CHECKSUM = re.compile(r"[0-9a-f]{64}")


def is_revision_checksum(value: Any) -> bool:
    """Whether a value names an advisory revision: a lowercase SHA-256 hex digest.

    The store applies the same rule in SQL, so both read the same records
    as naming a revision.
    """

    return isinstance(value, str) and _REVISION_CHECKSUM.fullmatch(value) is not None


def evaluation_record_coherent(match: Mapping[str, Any]) -> bool:
    """Whether a match row's latest evaluation record can describe the match.

    The record (read in the same statement as the match) must name a
    revision checksum (``is_revision_checksum``), agree with the match's status and installed version,
    be recorded no later than the match's evaluation and carry a well-formed
    identity basis. The reader and the Advisor both apply this rule.
    """

    evaluated = _moment(match.get("evaluated_at"))
    recorded = _moment(match.get("evaluation_recorded_at"))
    return (
        is_revision_checksum(match.get("evaluated_advisory_checksum"))
        and match.get("evaluated_status") == match.get("match_status")
        and match.get("evaluated_version") == match.get("installed_version")
        and recorded is not None
        and evaluated is not None
        and recorded <= evaluated
        and valid_identity_basis(match.get("component_identity"))
    )


def advisory_evidence_state(match: Mapping[str, Any]) -> str:
    """Whether a match row evaluated the advisory revision joined onto it.

    The shared rule for every consumer of a match row; the store applies its
    SQL form in the statement that reads the row, so filters, order and
    counts follow it too. ``verified`` needs a coherent evaluation record
    naming the joined (current) revision and activation and, unless the
    match already says withdrawn, a current advisory; a record of another
    revision or activation (identical content activated again), or of an
    advisory withdrawn since, is ``pending-reevaluation``; no usable record
    is ``unavailable``. The joined revision is ``catalog_advisory_checksum``
    and ``advisory_activation``: a row without them has no independent
    current revision (the published checksum is the evaluated one) and is
    ``unavailable``. A record from before activations were recorded (None)
    counts as the first activation (0).
    """

    if not evaluation_record_coherent(match):
        return "unavailable"
    if "catalog_advisory_checksum" not in match or "advisory_activation" not in match:
        return "unavailable"
    if match.get("evaluated_advisory_checksum") != match.get("catalog_advisory_checksum"):
        return "pending-reevaluation"
    evaluated_activation = match.get("evaluated_advisory_activation")
    current_activation = match.get("advisory_activation")
    if current_activation is None or (0 if evaluated_activation is None else evaluated_activation) != current_activation:
        return "pending-reevaluation"
    if match.get("advisory_current") is False and match.get("match_status") != "advisory-withdrawn":
        return "pending-reevaluation"
    return "verified"


def bind_advisory_evidence(match: Mapping[str, Any] | None, rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Advisory-derived evidence of the revision the stored match evaluated, or why there is none.

    The match row carries its latest evaluation record (checksum, status,
    version, time and identity basis) read in the same statement as the
    match. The record must agree with the match, and every entry read for the
    advisory must carry the evaluated checksum; then the entries, their CVE
    aliases, CVSS and source revision are ``verified``. Entries of another
    revision (replaced, or rotated between reads), or of an advisory
    withdrawn since a non-withdrawn outcome, give ``pending-reevaluation``; a missing or inconsistent record, or no entries,
    gives ``unavailable``. Unverified evidence carries only the evaluated
    checksum, never a value of the current revision.
    """

    empty = {"rows": [], "aliases": [], "cvss": None, "severity": None, "modified_at": None}
    if not isinstance(match, Mapping):
        return {"state": "unavailable", "checksum": None, **empty}
    coherent = evaluation_record_coherent(match)
    checksum = _text(match.get("evaluated_advisory_checksum"), 64) or None
    advisory_id = str(match.get("advisory_id") or "")
    entries = [row for row in rows if str(row.get("advisory_id") or "") == advisory_id]
    if not coherent or not entries:
        return {"state": "unavailable", "checksum": checksum if coherent else None, **empty}
    if any(str(row.get("checksum") or "") != checksum for row in entries):
        return {"state": "pending-reevaluation", "checksum": checksum, **empty}
    if match.get("match_status") != "advisory-withdrawn" and any(row.get("current") is False for row in entries):
        # Withdrawn after this evaluation: same content, but the outcome predates it.
        return {"state": "pending-reevaluation", "checksum": checksum, **empty}
    first = entries[0]
    aliases = first.get("aliases")
    return {
        "state": "verified",
        "checksum": checksum,
        "rows": entries,
        "aliases": [value for value in aliases if isinstance(value, str)] if isinstance(aliases, list) else [],
        "cvss": first.get("cvss"),
        "severity": first.get("severity") if first.get("severity") in _SEVERITY_ORDER else None,
        "modified_at": first.get("modified_at"),
    }


def _declared(row: Mapping[str, Any] | None) -> dict[str, Any]:
    """The version criteria the advisory declares for the selected affected entry.

    They come from the advisory record, never from the match, so they do not
    vary with the applicability outcome. Values are kept up to the catalog
    maxima; ``complete`` is False when an entry holds more than that.
    ``pending`` (the revision the match evaluated is no longer current),
    ``ambiguous`` and ``unavailable`` carry no values.
    """

    state = row.get("state") if isinstance(row, Mapping) else None
    if not isinstance(row, Mapping) or state in _WITHHELD_CRITERIA:
        return {"state": state if state in {"ambiguous", "pending"} else "unavailable", "exact_versions": [],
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
    evidence: Mapping[str, Any],
    kev_catalog: Mapping[str, Any] | None,
    kev_records: Mapping[str, Any] | None,
) -> tuple[dict[str, Any], list[str]]:
    """Reported exploitation from verified catalog membership.

    The CVE aliases are those of the verified advisory revision; without one
    the advisory's linkage to the catalog is not established. A negative
    needs an available, non-stale catalog, at least one exact CVE alias, and a
    lookup of every alias. Disagreement with the decision's own KEV evidence
    (a catalog rotation before reevaluation) is reported.
    """

    catalog = (kev_catalog or {}).get("active_catalog") or None
    freshness = _text((kev_catalog or {}).get("freshness"), 16) or "unavailable"
    verified = evidence.get("state") == "verified"
    every_alias = cve_aliases(evidence) if verified else []
    aliases = every_alias[:MAX_CVE_ALIASES]
    beyond_limit = len(every_alias) > MAX_CVE_ALIASES
    records = kev_records or {}
    codes: list[str] = []
    listed: list[str] = []
    if not catalog:
        state = "unavailable"
        codes += ["ACTIVE_EXPLOITATION_UNKNOWN", "KEV_CATALOG_UNAVAILABLE"]
    elif not verified:
        state = "unknown"
        codes.append("ACTIVE_EXPLOITATION_UNKNOWN")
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
        # The decision must also carry the listed records' ransomware state:
        # a listed alias replaced by another with a different ransomware
        # state is a pending reevaluation, not current agreement.
        listed_records = [
            record
            for alias in aliases
            if isinstance((record := records.get(alias)), Mapping) and record.get("kev_record_id")
        ]
        if consistent and state == "reported-in-kev" and all(
            "ransomware_campaign_status" in record for record in listed_records
        ):
            listed_ransomware = any(record.get("ransomware_campaign_status") == "Known" for record in listed_records)
            decided_ransomware = "EXPLOITATION_RANSOMWARE_KNOWN" in (decision.get("reason_codes") or ())
            consistent = listed_ransomware == decided_ransomware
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
    advisory_evidence: Mapping[str, Any] | None = None,
    identity_basis: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """One explained critical exposure item from authoritative records.

    Only exposure evidence is read as of ``as_of``. The decision, match, KEV
    catalog and asset are current records; ``temporal`` names the time and
    version that governs each, lists as ``conflicts`` any recorded after the
    cutoff, and as ``unverifiable`` any whose time cannot be established. In
    either case the item would not be a coherent snapshot of the cutoff.

    ``advisory_evidence`` comes from ``bind_advisory_evidence``; advisory
    values are used only when it is verified, and anything else is
    unverifiable. ``identity_basis`` is the identity basis recorded with the
    evaluation; it names the observed identity independently of the outcome.
    """

    has_match = bool(match)
    match = match or {}
    evidence = advisory_evidence if isinstance(advisory_evidence, Mapping) else {}
    evidence_state = evidence.get("state") if evidence.get("state") in EVIDENCE_STATES else "unavailable"
    verified = evidence_state == "verified"
    unknowns: list[str] = []
    if evidence_state == "pending-reevaluation":
        unknowns.append("ADVISORY_REVISION_REEVALUATION_PENDING")
        # The decision was issued with a revision that is no longer current.
        unknowns.append("DECISION_REEVALUATION_PENDING")
    elif evidence_state == "unavailable":
        unknowns.append("ADVISORY_REVISION_EVIDENCE_UNAVAILABLE")
    criteria = _declared(declared_criteria if verified else {"state": "pending" if has_match and
                                                             evidence_state == "pending-reevaluation"
                                                             else "unavailable"})
    if criteria["state"] == "ambiguous":
        unknowns.append("ADVISORY_CRITERIA_SELECTION_AMBIGUOUS")
    elif criteria["state"] == "unavailable":
        unknowns.append("ADVISORY_VERSION_CRITERIA_UNAVAILABLE")
    if not criteria["complete"]:
        unknowns.append("ADVISORY_CRITERIA_INCOMPLETE")
    if verified and isinstance(declared_criteria, Mapping) and declared_criteria.get("uncertain_entries"):
        unknowns.append("ADVISORY_ENTRY_IDENTITY_UNCERTAIN")
    if not valid_identity_basis(identity_basis):
        unknowns.append("COMPONENT_IDENTITY_BASIS_UNAVAILABLE")

    identity = _product_identity(match)
    if identity["state"] != "reviewed":
        unknowns.append("PRODUCT_IDENTITY_NOT_REVIEWED")
    observations = [
        value for value in match.get("evidence_ids") or [] if isinstance(value, str) and value.startswith(("cpv_", "cpe_"))
    ]
    if match.get("match_status") in {None, "version-unknown", "insufficient-evidence", "unsupported-comparison"}:
        unknowns.append("VERSION_APPLICABILITY_NOT_ESTABLISHED")

    active, exploitation_codes = _exploitation(decision, evidence, kev_catalog, kev_records)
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
    revision_bound = verified or not has_match
    severity_level = (_text(decision.get("severity"), 16) or None) if revision_bound else "unknown"
    # Judged at the cutoff from the observation time, so one snapshot gives one value.
    observation_freshness = component_observation_freshness(_moment(match.get("component_last_seen_at")), as_of)
    product_label = (
        f"{identity['vendor']}/{identity['product']}" if identity["state"] == "reviewed" else _text(match.get("component_name"))
    )
    if not decision.get("action_band"):
        action, basis = "No action: the decision is not current.", "decision-not-current"
    elif has_match and not verified:
        # The evaluated revision is no longer the advisory's current one (or
        # cannot be established): its fixed version is not a remediation basis.
        action = (
            "Reevaluate the match against the current advisory revision before planning remediation; "
            "the recorded evaluation used a revision that is no longer verified."
        )
        basis = "advisory-revision-pending"
    elif match.get("match_status") == "affected" and identity["state"] != "candidate" and fixed:
        action = f"Plan and test an upgrade of {product_label} to {fixed} or later; no automatic patching occurs."
        basis = "advisory-fixed-version"
    elif match.get("match_status") == "affected":
        action = "Establish a tested remediation or mitigation from the cited advisory; no fixed version is recorded."
        basis = "advisory-without-fixed-version"
    else:
        action = "Confirm product identity and installed version before planning remediation."
        basis = "applicability-not-established"

    # The source and record ID name the advisory, not a revision; every
    # revision value is that of the evaluated revision, and only once verified.
    advisory = {
        "advisory_id": _text(match.get("advisory_id"), 80) or None,
        "source": _text(match.get("source"), 80) or None,
        "source_record_id": _text(match.get("source_record_id"), 120) or None,
        "revision": evidence.get("modified_at") if verified else None,
        "checksum": _text(evidence.get("checksum"), 64) or None,
        "evidence_state": evidence_state,
    }
    catalog = (kev_catalog or {}).get("active_catalog") or {}
    inputs = {
        "decision": {"recorded_at": _moment(decision.get("evaluated_at")), "version": decision.get("ruleset_version")},
        "applicability": {
            "recorded_at": _moment(match.get("evaluated_at")),
            "version": match.get("engine_version"),
            "advisory_revision": _moment(evidence.get("modified_at")) if verified else None,
            "advisory_checksum": advisory["checksum"],
            "advisory_evidence": evidence_state,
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
        [name for name, required in present.items() if required and inputs[name]["recorded_at"] is None]
        # Advisory evidence of another or an unknown revision cannot be placed at any cutoff.
        + (["advisory_revision"] if has_match and not verified else [])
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
            # The identity of the basis the evaluation recorded, independent of the outcome.
            "observed_identity": basis_identity(identity_basis),
            "observation_evidence_ids": observations[:8],
            # The component observation's freshness at ``as_of``, the same whatever
            # finding rule the outcome produced.
            "observation_freshness": observation_freshness,
        },
        "applicability": {
            "match_id": _text(match.get("match_id"), 40) or None,
            "match_status": match.get("match_status"),
            # The match's own range and fixed version belong to the evaluated
            # revision; they are given only while it is verified.
            "affected_range": (_text(match.get("affected_range"), 300) or None) if revision_bound else None,
            "fixed_version": (fixed or None) if revision_bound else None,
            "engine_version": match.get("engine_version"),
            "reason_codes": list(match.get("reason_codes") or [])[:16],
            "advisory": advisory,
            "declared_criteria": criteria,
        },
        # The decision's severity was taken from the revision current when it was
        # issued, so it stands only while that revision is the one evaluated.
        # ``advisory`` is the evaluated revision's own severity, independent of
        # the outcome and of the finding rule.
        "severity": {
            "level": severity_level,
            "advisory": evidence.get("severity") if verified else None,
            "cvss": evidence.get("cvss") if verified else None,
        },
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
            "severity": severity_level,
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
    "evidence": set(EVIDENCE_STATES),
}
# Codes that restate the deterministic conclusion; a blinded packet omits them.
# Product identity review is restated from the recorded identity basis alone.
_CONCLUSION_CODES = frozenset(
    {"VERSION_APPLICABILITY_NOT_ESTABLISHED", "DECISION_REEVALUATION_PENDING", "PRODUCT_IDENTITY_NOT_REVIEWED"}
)
# Freshness codes judged from the decision's evidence; the finding rule an
# outcome produced decides that clock, so a blinded packet restates them from
# the observation's own freshness instead.
_FRESHNESS_CODES = {"stale": "EVIDENCE_STALE", "unknown": "EVIDENCE_FRESHNESS_UNKNOWN"}
_DECISION_FRESHNESS_CODES = frozenset(_FRESHNESS_CODES.values())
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
    the basis the evaluation recorded, never the identity of the entry the
    outcome chose. The digest covers exactly the delivered JSON.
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
    # A blinded packet names the identity of the recorded basis, so it neither
    # restates an identity verdict nor follows the entry the outcome chose.
    identity = software.get("observed_identity") if blinded else software["product_identity"]
    identity = identity or {"state": "candidate", "vendor": None, "product": None}
    # A finding rule issues its decision's severity and judges its evidence
    # freshness for its own outcome; a blinded packet takes the evaluated
    # revision's severity and the observation's freshness instead.
    severity_level = (item["severity"].get("advisory") or "unknown") if blinded else item["severity"]["level"]
    freshness = software.get("observation_freshness", "unknown") if blinded else item["evidence_freshness"]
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
            "advisory_evidence_state": safe(
                "applicability.advisory_evidence_state", advisory.get("evidence_state"), "evidence"
            ),
        },
        "severity": {
            "level": safe("severity.level", severity_level, "severity"),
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
            "severity": safe("impact.severity", severity_level, "severity"),
        },
        "evidence_freshness": safe("evidence_freshness", freshness, "freshness"),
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
        if _PATTERNS["code"].fullmatch(str(value))
        and not (blinded and (value in _CONCLUSION_CODES or value in _DECISION_FRESHNESS_CODES))
    ]
    if blinded and freshness in _FRESHNESS_CODES:
        unknowns.append(_FRESHNESS_CODES[freshness])
    if blinded and identity["state"] != "reviewed":
        unknowns.append("PRODUCT_IDENTITY_NOT_REVIEWED")
    if withheld:
        unknowns.append("PACKET_VALUE_WITHHELD")
    packet["unknowns"] = unknowns
    packet["withheld"] = withheld
    delivered = json.loads(json.dumps(packet, default=_iso, ensure_ascii=True))
    delivered["content_digest"] = packet_digest(delivered)
    return delivered
