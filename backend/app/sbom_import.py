"""Offline declared evidence only. No installation, removal, VEX or trust decisions."""

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime

from .component_intelligence import parse_purl


@dataclass(frozen=True)
class Declaration:
    ref: str
    purl: str
    declared: tuple[str, ...]
    concluded: tuple[str, ...]
    unspecified: tuple[str, ...] = ()


@dataclass(frozen=True)
class DeclaredGraph:
    site_id: str
    digest: str
    format: str
    document: str
    revision: int | None
    created: datetime
    root: str
    artifact_sha256: str
    packages: tuple[Declaration, ...]
    edges: tuple[tuple[str, str], ...]


def _require(ok):
    if not ok:
        raise ValueError("Invalid or unsupported SBOM declaration")


def _text(value):
    _require(isinstance(value, str) and 0 < len(value) <= 600)
    _require(value.isprintable() and value == value.strip())
    value.encode("utf-8")
    return value


def _rows(values, limit=4096):
    _require(isinstance(values, list) and len(values) <= limit)
    return values


def _unique(pairs):
    obj = dict(pairs)
    _require(len(obj) == len(pairs))
    return obj


def _invalid_number(_):
    raise ValueError("Non-finite number")


def _declaration(row, cdx):
    name = _text(row["name"])
    declared, concluded, unspecified = [], [], []
    if cdx:
        ref, version, raw = row["bom-ref"], row["version"], row["purl"]
        for item in _rows(row.get("licenses", []), 64):
            entry = item["license"]
            target = unspecified
            if "acknowledgement" in entry:
                kind = entry["acknowledgement"]
                _require(kind in ("declared", "concluded"))
                target = declared if kind == "declared" else concluded
            target.append(_text(entry["id"]))
    else:
        ref, version = row["SPDXID"], row["versionInfo"]
        refs = [r for r in _rows(row["externalRefs"], 64) if r["referenceType"] == "purl"]
        _require(len(refs) == 1 and refs[0]["referenceCategory"] == "PACKAGE-MANAGER")
        raw = refs[0]["referenceLocator"]
        declared.append(_text(row["licenseDeclared"]))
        concluded.append(_text(row["licenseConcluded"]))
    parsed = parse_purl(_text(raw))
    _require(parsed and parsed.name == name and parsed.version == _text(version))
    return Declaration(_text(ref), parsed.canonical, tuple(declared), tuple(concluded), tuple(unspecified))


def normalize_sbom(data: bytes, *, site_id: str) -> DeclaredGraph:
    """Normalize a bounded single-artifact subset. Caller supplies the authorized site."""
    _require(isinstance(data, bytes) and len(data) <= 2_097_152)
    _require(re.fullmatch(r"[A-Za-z0-9._-]{1,128}", _text(site_id)))
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_number)
        _require(isinstance(doc, dict) and "vulnerabilities" not in doc)
        cdx = "bomFormat" in doc
        _require(cdx != ("spdxVersion" in doc))
        pairs = []
        revision = None
        if cdx:
            _require(doc["bomFormat"] == "CycloneDX" and doc["specVersion"] in ("1.4", "1.5", "1.6", "1.7"))
            fmt, document, revision = "CycloneDX-" + doc["specVersion"], doc["serialNumber"], doc["version"]
            _require(re.fullmatch(r"urn:uuid:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", _text(document)))
            _require(type(revision) is int and 0 < revision < 2**63)
            created = doc["metadata"]["timestamp"]
            root = doc["metadata"]["component"]
            root_ref = _text(root["bom-ref"])
            # Containment contributes packages only. Dependency direction comes from explicit links.
            rows = [root]

            def collect(items, level):
                _require(level <= 16)
                for item in _rows(items):
                    _require(isinstance(item, dict) and len(rows) < 4097)
                    rows.append(item)
                    if "components" in item:
                        collect(item["components"], level + 1)

            _require("components" in doc or "components" in root)
            collect(doc.get("components", []), 1)
            collect(root.get("components", []), 1)
            hashes = [h["content"] for h in _rows(root["hashes"], 64) if h["alg"] == "SHA-256"]
            parents = set()
            for link in _rows(doc["dependencies"], 4097):
                parent = _text(link["ref"])
                _require(parent not in parents and "provides" not in link)
                parents.add(parent)
                pairs.extend((parent, _text(child)) for child in _rows(link["dependsOn"]))
                _require(len(pairs) <= 16384)
            _require(parents == {_text(r["bom-ref"]) for r in rows})
        else:
            _require(doc["spdxVersion"] in ("SPDX-2.2", "SPDX-2.3"))
            fmt, document = doc["spdxVersion"], doc["documentNamespace"]
            created = doc["creationInfo"]["created"]
            root_ref, = _rows(doc["documentDescribes"], 1)
            root_ref = _text(root_ref)
            rows = _rows(doc["packages"], 4097)
            root, = [r for r in rows if r["SPDXID"] == root_ref]
            hashes = [h["checksumValue"] for h in _rows(root["checksums"], 64) if h["algorithm"] == "SHA256"]
            for link in _rows(doc["relationships"], 16384):
                relation = link["relationshipType"]
                _require(relation in ("DEPENDS_ON", "DEPENDENCY_OF"))
                left, right = _text(link["spdxElementId"]), _text(link["relatedSpdxElement"])
                pairs.append((left, right) if relation == "DEPENDS_ON" else (right, left))

        artifact, = hashes
        _require(re.fullmatch("[a-fA-F0-9]{64}", _text(artifact)))
        timestamp = datetime.fromisoformat(_text(created))
        _require(timestamp.tzinfo is not None)
        packages = tuple(_declaration(row, cdx) for row in rows)
        index = {p.ref: p.purl for p in packages}
        _require(len(index) == len(set(index.values())) == len(packages))
        _require(len(pairs) == len(set(pairs)) and all(a != b for a, b in pairs))
        edges = tuple(sorted((index[a], index[b]) for a, b in pairs))
        return DeclaredGraph(
            site_id, hashlib.sha256(data).hexdigest(), fmt, _text(document), revision, timestamp,
            index[root_ref], artifact.lower(), packages, edges,
        )
    except (KeyError, TypeError, AttributeError, RecursionError, ValueError) as exc:
        raise ValueError("Invalid or unsupported SBOM declaration") from exc
