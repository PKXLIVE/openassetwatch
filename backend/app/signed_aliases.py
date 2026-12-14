"""Read the pinned local alias release alongside a reviewed mapping catalog."""
import base64
import hashlib
import json
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .advisory_bundle import _decompress_gzip, _reject_duplicate_pairs

_TYPE = "application/vnd.openctem.vulnfeed.aliases+json"
_MAX_ENTRIES = 200_000


def _valid_key(value):
    part, vendor, product = value.split(":")
    return part in ("a", "o", "h") and all(
        0 < len(token.encode("utf8")) <= 128 and token != "-" and token.lower() == token
        and all(ch not in "*? " and 32 <= ord(ch) != 127 for ch in token)
        for token in (vendor, product)
    )


def _require(ok):
    if not ok:
        raise ValueError("invalid signed alias release")


def _decode(raw):
    return json.loads(raw.decode("utf8"), object_pairs_hook=_reject_duplicate_pairs)


def verify_aliases(read, env, mapping_bytes, mappings):
    """Use a separately pinned release. No URL, payload or caller can select a key."""
    manifest = read("aliases.manifest.dsse.json", 65536)
    digest = hashlib.sha256(manifest).hexdigest()
    _require(env["OPENASSETWATCH_ALIAS_MANIFEST_SHA256"] == digest)
    _require(env["OPENASSETWATCH_ALIAS_MAPPING_SHA256"] == hashlib.sha256(mapping_bytes).hexdigest())
    key = bytes.fromhex(env["OPENASSETWATCH_ALIAS_PUBLIC_KEY"])
    envelope = _decode(manifest)
    _require(envelope["payloadType"] == _TYPE)
    payload = base64.b64decode(envelope["payload"], validate=True)
    signature, = envelope["signatures"]
    _require(signature["keyid"] == "SHA256:" + hashlib.sha256(key).hexdigest())
    message = f"DSSEv1 {len(_TYPE)} {_TYPE} {len(payload)} ".encode() + payload
    Ed25519PublicKey.from_public_bytes(key).verify(base64.b64decode(signature["sig"], validate=True), message)
    body = _decode(payload)
    _require(body["schema"] == "openctem.vulnfeed.aliases/v1")
    _require(type(body["version"]) is int and type(body["sequence"]) is int
             and 0 < body["version"] <= body["sequence"] < 2**64
             and str(body["sequence"]) == env["OPENASSETWATCH_ALIAS_SEQUENCE"])
    start, end = [datetime.fromisoformat(body[k].replace("Z", "+00:00")) for k in ("created_at", "expires_at")]
    _require(start <= datetime.now(timezone.utc) < end)
    files = body["files"]
    _require([f["name"] for f in files] == ["aliases.jsonl.gz", "aliases-state.jsonl.gz"])
    targets = {}
    for spec in files:
        data = read(spec["name"], 8 << 20)
        _require(type(spec["size"]) is int and len(data) == spec["size"]
                 and hashlib.sha256(data).hexdigest() == spec["sha256"])
        if spec is files[1]:
            continue  # Learner state is authenticated but never used for identity.
        _require(type(spec["records"]) is int and 0 <= spec["records"] <= _MAX_ENTRIES)
        raw = _decompress_gzip(data, maximum_bytes=64 << 20, maximum_ratio=200)
        _require(raw.count(b"\n") <= _MAX_ENTRIES)
        for line in raw.split(b"\n"):
            if not line:
                continue
            _require(len(line) <= 4096)
            entry = _decode(line)
            name, target = entry["value"], entry["target"]
            _require(entry["kind"] == "cpe" and _valid_key(name) and _valid_key(target)
                     and name != target and name not in targets)
            targets[name] = target if entry["basis"] == "curated" else None
        _require(len(targets) == spec["records"])
    for item in mappings:
        source = item.observed.alias_cpe
        if source and item.status == "reviewed":
            expected = f"a:{item.canonical.vendor}:{item.canonical.product}"
            _require(source.startswith("a:") and targets.get(source) == expected and expected not in targets
                     and item.observed.platforms
                     and (item.observed.architectures or item.observed.architecture_independent))
    return digest, end
