"""Bounded projection of existing inventory, independent of imported declarations."""
from .component_intelligence import parse_purl

MAX_EXPORT_COMPONENTS = 10_000


def inventory_rows(rows, site, asset):
    if len(rows) > MAX_EXPORT_COMPONENTS:
        raise OverflowError("inventory export exceeds the component limit")
    result = []
    for row in rows:
        if row["site_id"] != site or not row["asset_id"] or (asset is not None and row["asset_id"] != asset):
            raise ValueError("inventory subject mismatch")
        # Matching also returns inactive rows contradicted by active native evidence.
        # Never label that set current or silently truncate the exported inventory.
        if row["active"] is not True:
            raise ValueError("conflicting inventory presence")
        version = None if row["version_evidence_withheld"] else row["version"] or None
        # Only pass a recorded coordinate consistent with this component. Never export URL qualifiers.
        raw = row["canonical_identifier"] or ""
        parsed = parse_purl(raw) if version and "?" not in raw and "#" not in raw else None
        known = (parsed and parsed.name == row["normalized_name"] and parsed.ecosystem == row["ecosystem"]
                 and parsed.namespace == row.get("namespace") and parsed.version in (None, version))
        result.append(dict(name=row["name"], version=version, freshness=row["freshness"],
                           purl=parsed.canonical if known else None))
    return result
