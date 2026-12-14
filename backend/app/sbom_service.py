"""Site-scoped SBOM preview. Declared associations never create inventory or findings."""

from collections import defaultdict, deque
import json
import re

from .component_intelligence import parse_purl, purl_identity
from .sbom_import import _unique, normalize_sbom
from .version_intelligence import version_satisfies_range


def _depths(graph):
    """Shortest declared dependency distance. Disconnected entries have no depth."""
    children = defaultdict(list)
    for parent, child in graph.edges:
        children[parent].append(child)
    depth = {graph.root: 0}
    pending = deque([graph.root])
    while pending:
        parent = pending.popleft()
        for child in children[parent]:
            if child not in depth:
                depth[child] = depth[parent] + 1
                pending.append(child)
    return depth


def _version_basis(package, row):
    if not package.version or row.get("platforms") or row.get("architectures"):
        return "identity-only", []
    if package.version in row.get("exact_versions", []):
        return "exact-version-listed", []
    # Generic coordinates do not establish a vendor's version ordering.
    if package.ecosystem not in {"npm", "nuget", "pypi", "golang", "deb", "alpine", "rpm", "maven"}:
        return "identity-only", []
    matched = []
    for interval in row.get("ranges", []):
        if not interval.get("range_id") or not any(
            interval.get(field) for field in ("introduced", "fixed", "last_affected")
        ):
            continue
        status, _ = version_satisfies_range(
            ecosystem=package.ecosystem, installed_version=package.version,
            introduced=interval.get("introduced"),
            introduced_inclusive=interval.get("introduced_inclusive", True),
            fixed=interval.get("fixed"), fixed_inclusive=interval.get("fixed_inclusive", False),
            last_affected=interval.get("last_affected"),
            last_affected_inclusive=interval.get("last_affected_inclusive", True),
        )
        if status == "affected":
            matched.append(interval["range_id"])
    return ("declared-version-in-range" if matched else "identity-only"), matched


def preview(data: bytes, *, site_id: str, store, allowed_imports):
    """allowed_imports comes from current trusted server policy, never from an upload."""
    graph = normalize_sbom(data, site_id=site_id)
    depths = _depths(graph)
    packages = defaultdict(list)
    ecosystems = set()
    for declaration in graph.packages:
        package = parse_purl(declaration.purl)
        identity = purl_identity(declaration.purl)
        if package and identity:
            packages[identity].append(package)
            ecosystems.add(package.ecosystem)
    correlations = []
    approved = frozenset(allowed_imports)
    if approved and ecosystems:
        rows = store.list_advisories_for_matching(ecosystems=sorted(ecosystems), limit=4097)
        if len(rows) > 4096:
            raise OverflowError("advisory preview limit exceeded")
        for row in rows:
            if (row.get("current") is not True or row.get("withdrawn_at")
                    or row["catalog_import_id"] not in approved):
                continue
            target = parse_purl(row.get("canonical_identifier"))
            if not target or target.ecosystem != row["ecosystem"]:
                continue
            for package in packages.get(purl_identity(target.canonical), ()):
                if target.version and target.version != package.version:
                    continue
                if len(correlations) >= 4096:
                    raise OverflowError("correlation limit exceeded")
                basis, range_ids = _version_basis(package, row)
                correlations.append({
                    "purl": package.canonical, "basis": basis, "range_ids": range_ids,
                    "dependency_depth": depths.get(package.canonical),
                    "source": row["source"], "catalog_import_id": row["catalog_import_id"],
                    "advisory_id": row["advisory_id"], "affected_id": row["affected_id"],
                    "advisory_checksum": row["checksum"],
                })
    return {"graph": graph, "correlations": correlations,
            "correlation_scope": "approved-imports" if approved else "no-approved-imports", "installation_status": "unknown",
            "applicability": "unknown", "evidence_type": "declared-only"}



def configured_pins(raw):
    """Optional deployment-owned JSON. No uploaded document can grant trust."""
    if not raw:
        return {}
    try:
        if len(raw) > 65536:
            raise ValueError
        pins = json.loads(raw, object_pairs_hook=_unique)
        if not isinstance(pins, dict):
            raise ValueError
        for site, sources in pins.items():
            if not site or not isinstance(sources, dict):
                raise ValueError
            for source, digest in sources.items():
                if not source or not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest):
                    raise ValueError
        return pins
    except (ValueError, RecursionError):
        raise ValueError("invalid SBOM catalog pins") from None


def approved_ids(site, pins, rows, verify):
    """The site must explicitly approve the exact normalized catalog digest."""

    allowed = pins.get(site, {})
    return frozenset(
        row["import_id"] for row in rows
        if re.fullmatch("[a-f0-9]{64}", row["catalog_checksum"])
        and allowed.get(row["source_id"]) == row["catalog_checksum"]
        and all("synthetic" not in row[key].casefold() for key in ("source", "source_id", "catalog_version"))
        and verify(row)
    )
