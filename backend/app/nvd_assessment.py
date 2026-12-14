"""Read supplemental application evidence alongside one persisted assessment.

Trusted internal callers supply authorized sites and a reviewed configuration,
including prerequisite evidence bound to the same snapshot and validity window.
No raw request fields, feed ingestion, finding updates or coverage credits.
"""

from datetime import datetime
import re
from typing import TYPE_CHECKING

from .nvd_applicability import Condition, Group, Installation, evaluate
from .product_identity import ProductMappingError, apply_product_identities, load_configured_product_mappings
from .vulnerability_matching import identity_basis, identity_basis_key

if TYPE_CHECKING:
    from .vulnerability_store import SqlVulnerabilityStore


def assess_persisted_match(
    store: "SqlVulnerabilityStore", *, authorized_sites: tuple[str, ...], site_id: str, asset_id: str,
    component_id: str, match_id: str, snapshot_id: str, mapping_ref: str, cve: str, revision: str,
    valid_from: datetime, expires: datetime, now: datetime, rule: Condition,
    prerequisites: Group | bool | None,
) -> dict:
    """One configuration failing never means the overall CVE is excluded."""
    if not isinstance(authorized_sites, tuple) or not site_id or site_id not in authorized_sites:
        raise PermissionError("site denied")
    if not all(isinstance(key, str) and key for key in (site_id, asset_id, component_id, match_id)):
        raise ValueError("missing scope")
    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", cve) or not re.fullmatch(r"sha256:[a-f0-9]{64}", revision):
        raise ValueError("invalid configuration reference")
    if any(t.utcoffset() is None for t in (valid_from, now, expires)) or valid_from >= expires:
        raise ValueError("invalid evidence window")
    page, current = store.applicability_snapshot(site_id=site_id, asset_id=asset_id, authorized_sites=(site_id,),
                                                 component_id=component_id, match_id=match_id)
    scope = dict(site_id=site_id, asset_id=asset_id, component_id=component_id, match_id=match_id)
    if (page["total"] != 1 or len(page["items"]) != 1
            or any(page["items"][0].get(key) != val for key, val in scope.items())):
        raise LookupError("match unavailable")
    row = page["items"][0]
    result = dict(**scope, cve=cve, revision=revision, mapping_ref=mapping_ref, snapshot_id=snapshot_id,
                  valid_from=valid_from, expires=expires, as_of=now, configuration="unknown",
                  vendor_status=None, advisory_checksum=None)
    if not valid_from <= now < expires:
        return dict(result, reason="configuration-outside-window")
    if (row.get("advisory_evidence_state") != "verified" or not row.get("advisory_checksum")
            or row.get("advisory_current") is not True or row.get("withdrawn_at") is not None
            or row.get("evaluated_status") != row.get("match_status")):
        return dict(result, reason="advisory-unverified")
    aliases = row.get("aliases")
    if cve != row.get("source_record_id") and (not isinstance(aliases, list) or cve not in aliases):
        return dict(result, reason="cve-unbound")
    version = row.get("component_normalized_version")
    if (not snapshot_id or row.get("component_source_snapshot_id") != snapshot_id
            or row.get("component_freshness") != "fresh" or row.get("component_active") is not True
            or not version or row.get("evaluated_version") != version):
        return dict(result, reason="observation-unverified")
    basis = row.get("component_identity")
    mapping = basis.get("mapping") if isinstance(basis, dict) else None
    product = mapping.get("reviewed_product") if isinstance(mapping, dict) else None
    if (not isinstance(product, dict) or mapping.get("state") != "reviewed" or not mapping_ref
            or product.get("mapping_ref") != mapping_ref or not row.get("ecosystem")
            or basis.get("ecosystem") != row["ecosystem"]):
        return dict(result, reason="mapping-unverified")
    if not current or current.get("normalized_version") != version:
        return dict(result, reason="observation-unverified")
    try:
        live = identity_basis(apply_product_identities([current], load_configured_product_mappings())[0])
    except ProductMappingError:
        return dict(result, reason="mapping-unverified")
    if identity_basis_key(live) != identity_basis_key(basis):
        return dict(result, reason="identity-changed")
    # Never infer CPE target_sw or target_hw from free-form platform labels.
    fields = ("a", product.get("vendor"), product.get("product"), version, *([None] * 7))
    installation = Installation(fields, reviewed=True, ecosystem=row["ecosystem"])
    decision = evaluate(rule, installation, prerequisites)
    return dict(result, configuration=decision, reason="configuration-" + decision,
                vendor_status=row["match_status"], advisory_checksum=row["advisory_checksum"])

