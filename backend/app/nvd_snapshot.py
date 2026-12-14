"""Bounded OpenCTEM v1 NVD snapshots for current protected finding detail.

Only the deployment selects a local, digest-pinned release. No inferred exclusions,
history writes, version scheme guesses, external reads or finding changes.
"""
import base64
from datetime import datetime, timedelta
import hashlib
import os
from pathlib import Path
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .advisory_bundle import _decompress_gzip
from .nvd_applicability import Condition, Group, Installation, evaluate
from .nvd_assessment import assess_persisted_match
from .product_identity import _read_local
from .signed_aliases import _decode, _require

_TYPE = "application/vnd.openctem.vulnfeed.manifest+json"
_PREFIX = "OPENASSETWATCH_NVD_"
_VALIDITY = timedelta(days=7)


def _timestamp(value):
    # The upstream writer truncates manifest and source timestamps to UTC seconds.
    _require(isinstance(value, str) and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:Z|\+00:00)", value))
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _window(body, now):
    _require(isinstance(body["sources"], list))
    source, = body["sources"]
    _require(isinstance(source, dict) and set(source) == {"name", "terms", "attribution", "as_of"}
             and source["name"] == "nvd" and source["terms"] == "https://nvd.nist.gov/developers/terms-of-use"
             and source["attribution"] ==
             "This product uses data from the NVD API but is not endorsed or certified by the NVD.")
    as_of = _timestamp(source["as_of"])
    created, expires = _timestamp(body["created_at"]), _timestamp(body["expires_at"])
    # Repackaging old data must not restart its freshness window.
    _require(as_of <= created <= now < expires and expires - created <= _VALIDITY and now - as_of < _VALIDITY)
    return as_of, created, expires


def _records(root, kind, spec):
    filename = f"snapshot-{kind}.jsonl.gz"
    _require(spec["name"] == filename and type(spec["records"]) is int and 0 <= spec["records"] <= 20000)
    data = _read_local(root / filename, 4 << 20)
    _require(type(spec["size"]) is int and len(data) == spec["size"]
             and hashlib.sha256(data).hexdigest() == spec["sha256"])
    raw = _decompress_gzip(data, maximum_bytes=16 << 20, maximum_ratio=200)
    _require(raw.count(b"\n") == spec["records"] and raw.endswith(b"\n"))
    for line in raw[:-1].split(b"\n"):
        _require(0 < len(line) <= 1 << 20)
        row = _decode(line)
        _require(isinstance(row, dict))
        yield row


def _tree(configs, matches):
    """Only positive vulnerable witnesses can establish this component's match.

    The flattened feed cannot reconstruct a lost condition. When the signed
    vulnerability retains NVD configurations, require a proof in that tree too.
    Other installations and negative evidence are unavailable in this scope.
    """
    remaining = 255

    def group(obj, key, child):
        nonlocal remaining
        _require(isinstance(obj, dict) and obj.keys() <= {"operator", "negate", key})
        items = obj[key]
        _require(isinstance(items, list) and 1 <= len(items) <= 64)
        remaining -= len(items)
        _require(remaining >= 0)
        op = obj.get("operator", "OR" if len(items) == 1 else None)
        _require(op in ("AND", "OR") and type(obj.get("negate", False)) is bool)
        terms = tuple(child(item) for item in items)
        # No proof of absence from a single observed installation.
        return None if obj.get("negate") else Group(op, terms)

    def bound(item, prefix):
        inc, exc = prefix + "Including", prefix + "Excluding"
        _require(not (inc in item and exc in item))
        if inc not in item and exc not in item:
            return None, False
        value = item[inc if inc in item else exc]
        _require(isinstance(value, str) and value)
        return value, inc in item

    def leaf(item):
        _require(isinstance(item, dict) and type(item["vulnerable"]) is bool)
        _require(item.keys() <= {"criteria", "vulnerable", "matchCriteriaId", "versionStartIncluding",
                                "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"})
        parts = item["criteria"].split(":")
        _require(len(parts) == 13 and parts[:2] == ["cpe", "2.3"])
        start, inc = bound(item, "versionStart")
        end, incl = bound(item, "versionEnd")
        rule = Condition(tuple(parts[2:]), start, end, inc, incl)
        return True if item["vulnerable"] and rule in matches else None

    return group({"operator": "OR", "configs": configs}, "configs",
                 lambda cfg: group(cfg, "nodes", lambda node: group(node, "cpeMatch", leaf)))


def _configuration(env, now, cves, product, match):
    root = Path(env[_PREFIX+"DIRECTORY"])
    raw = _read_local(root / "snapshot.manifest.dsse.json", 1 << 20)
    digest = hashlib.sha256(raw).hexdigest()
    _require(digest == env[_PREFIX+"MANIFEST_SHA256"])
    envelope = _decode(raw)
    _require(envelope["payloadType"] == _TYPE)
    payload = base64.b64decode(envelope["payload"], validate=True)
    signature, = envelope["signatures"]
    key = bytes.fromhex(env[_PREFIX+"PUBLIC_KEY"])
    _require(signature["keyid"] == "SHA256:" + hashlib.sha256(key).hexdigest())
    message = f"DSSEv1 {len(_TYPE)} {_TYPE} {len(payload)} ".encode() + payload
    Ed25519PublicKey.from_public_bytes(key).verify(base64.b64decode(signature["sig"], validate=True), message)
    body = _decode(payload)
    _require(body["schema"] == "openctem.vulnfeed/v1" and body["kind"] == "snapshot"
             and type(body["sequence"]) is int and 0 < body["sequence"] < 2**64
             and str(body["sequence"]) == env[_PREFIX+"SEQUENCE"])
    as_of, start, end = _window(body, now)
    products, vulns, ranges = body["files"]
    vendor, name = product["vendor"], product["product"]
    cpe = f"cpe:a:{vendor}:{name}"
    identity, = (p for p in _records(root, "products", products) if p["key"] == cpe)
    _require((identity["part"], identity["cpe_vendor"], identity["cpe_product"]) == ("a", vendor, name))
    vuln, = (v for v in _records(root, "vulns", vulns) if v["id"] in cves)
    _require(vuln["status"] in {"Analyzed", "Modified"})
    version = match["component_normalized_version"]
    observed = Installation(("a", vendor, name, version, *([None] * 7)), True, match["ecosystem"])
    rows = [r for r in _records(root, "ranges", ranges)
            if r["vuln"] == vuln["id"] and r["product"] == cpe and r["source"] == "nvd"]
    _require(1 <= len(rows) <= 64)
    rules = [_range(row, vendor, name) for row in rows]
    _require(len(set(rules)) == len(rules))
    matches = {rule for rule in rules if evaluate(rule, observed) == "match"}
    prerequisites = _tree(vuln["configurations"], matches) if "configurations" in vuln else bool(matches)
    witness = next((rule for rule in rules if rule in matches), rules[0])
    args = dict(cve=vuln["id"], revision="sha256:"+digest, valid_from=start,
                expires=min(end, as_of + _VALIDITY), rule=witness, prerequisites=prerequisites)
    return args, as_of, end


def _range(row, vendor, name):
    _require(row["scheme"] == "generic" and row["edition"] == row["target"] == ""
             and row.get("condition", "") == "")
    exact, lower, upper = (row.get(k, "") for k in ("exact", "start", "end"))
    _require(all(isinstance(v, str) for v in (exact, lower, upper)) and bool(exact) != bool(lower or upper))
    _require(type(row["start_incl"]) is bool and type(row["end_incl"]) is bool)
    _require(not exact or re.fullmatch(r"[a-z0-9][a-z0-9._+-]{0,127}", exact))
    return Condition(("a", vendor, name, exact or "*", *(["*"]*7)), lower or None, upper or None,
                     bool(lower and row["start_incl"]), bool(upper and row["end_incl"]))


class _BoundSnapshot:
    """Require all tree leaves to refer to the same observation as the protected read."""

    def __init__(self, store, match):
        self.store = store
        self.match = match

    def applicability_snapshot(self, **scope):
        page, current = self.store.applicability_snapshot(**scope)
        row, = page["items"]
        for field in ("component_normalized_version", "ecosystem", "component_identity"):
            _require(row[field] == self.match[field])
        return page, current


def supplement(store, site, match, now, *, historical=False):
    if historical or not site or os.getenv(_PREFIX+"SITE") != site:
        return None
    env = {k: v for k, v in os.environ.items() if k.startswith(_PREFIX)}
    unknown = {"configuration": "unknown", "reason": "no-verified-configuration"}
    if not match or match.get("site_id") != site or match.get("advisory_evidence_state") != "verified":
        return unknown
    try:
        product = match["component_identity"]["mapping"]["reviewed_product"]
        cves = {v for v in [match.get("source_record_id"), *(match.get("aliases") or [])]
                if isinstance(v, str) and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", v)}
        _require(cves and product)
        args, source_as_of, manifest_expires = _configuration(env, now, cves, product, match)
        result = assess_persisted_match(
            _BoundSnapshot(store, match), authorized_sites=(site,), site_id=site, asset_id=match["asset_id"],
            component_id=match["component_id"], match_id=match["match_id"],
            snapshot_id=match["component_source_snapshot_id"], mapping_ref=product["mapping_ref"],
            now=now, **args,
        )
    except (InvalidSignature, ValueError, TypeError, KeyError, AttributeError, RecursionError, OSError, LookupError):
        return unknown
    if (result["advisory_checksum"] != match.get("advisory_checksum")
            or result["vendor_status"] != match.get("match_status")):
        return unknown
    # A flattened AND of two vulnerable products can yield two independent
    # bare ranges. Only a signed tree can prove the overall configuration.
    if result["configuration"] == "match" and not isinstance(args["prerequisites"], Group):
        result.update(configuration="unknown", range_evidence="match", reason="range-only-no-configuration-tree")
    elif result["configuration"] == "excluded":
        result.update(configuration="unknown", reason="no-confirmed-range")
    return dict(result, source="nvd", source_as_of=source_as_of, manifest_expires=manifest_expires)
