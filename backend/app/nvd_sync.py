"""Offline staging of operator-pinned OpenCTEM snapshots. No feed or process activation.

Use a dedicated, private local state directory outside the incoming directory.
History is append-only. An interrupted writer lock requires operator inspection.
"""
import base64
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .nvd_snapshot import _PREFIX, _TYPE, _records, _window
from .product_identity import _read_local
from .signed_aliases import _decode, _require

_MANIFEST = "snapshot.manifest.dsse.json"
_KINDS = ("products", "vulns", "ranges")


def _verify(path, key, sequence, digest, now, *, historical=False):
    raw = _read_local(path / _MANIFEST, 1 << 20)
    _require(hashlib.sha256(raw).hexdigest() == digest)
    envelope = _decode(raw)
    _require(envelope["payloadType"] == _TYPE)
    signature, = envelope["signatures"]
    _require(signature["keyid"] == "SHA256:" + hashlib.sha256(key).hexdigest())
    payload = base64.b64decode(envelope["payload"], validate=True)
    message = f"DSSEv1 {len(_TYPE)} {_TYPE} {len(payload)} ".encode() + payload
    Ed25519PublicKey.from_public_bytes(key).verify(base64.b64decode(signature["sig"], validate=True), message)
    body = _decode(payload)
    _require(body["schema"] == "openctem.vulnfeed/v1" and body["kind"] == "snapshot"
             and type(body["sequence"]) is int and body["sequence"] == sequence)
    # Old snapshots still bind the high-water mark after they expire.
    if historical:
        now = datetime.fromisoformat(body["created_at"].replace("Z", "+00:00"))
    source, created, _ = _window(body, now)
    if not historical:
        products, vulns, ranges = body["files"]
        keys = set()
        for product in _records(path, "products", products):
            identity = product["key"]
            _require(identity == f"cpe:{product['part']}:{product['cpe_vendor']}:{product['cpe_product']}"
                     and identity not in keys)
            keys.add(identity)
        ids = set()
        for vuln in _records(path, "vulns", vulns):
            _require(isinstance(vuln["id"], str) and vuln["id"] not in ids and isinstance(vuln["status"], str))
            ids.add(vuln["id"])
        for row in _records(path, "ranges", ranges):
            _require(row["source"] == "nvd" and row["product"] in keys and row["vuln"] in ids
                     and (not row.get("condition") or row["condition"] in keys))
    return source, created


def _flush(directory):
    if os.name == "posix":
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def stage(state: Path, env, now):
    """Return deployment pins for a verified local copy without changing the environment."""
    pins = {_PREFIX + k: env[_PREFIX + k] for k in
            ("SITE", "PUBLIC_KEY", "SEQUENCE", "MANIFEST_SHA256", "DIRECTORY")}
    incoming = Path(pins[_PREFIX + "DIRECTORY"])
    site = pins[_PREFIX + "SITE"]
    key = bytes.fromhex(pins[_PREFIX + "PUBLIC_KEY"])
    sequence = int(pins[_PREFIX + "SEQUENCE"])
    digest = pins[_PREFIX + "MANIFEST_SHA256"]
    _require(site and len(key) == 32 and 0 < sequence < 2**64 and str(sequence) == pins[_PREFIX + "SEQUENCE"])
    _require(state.is_absolute() and state.is_dir() and state.resolve() == state and incoming.is_absolute()
             and not state.is_relative_to(incoming.resolve()) and not incoming.resolve().is_relative_to(state))
    root = state / hashlib.sha256(site.encode()).hexdigest()
    root.mkdir(mode=0o700, exist_ok=True)
    _require(root.resolve() == root)
    lock = root / ".writer"
    lock.mkdir(mode=0o700)
    try:
        history = sorted(p for p in root.iterdir() if p != lock)
        previous = None
        if history:
            last = history[-1]
            _require(last.resolve() == last)
            number, old_digest = last.name.split("-")
            _require(number == f"{int(number):020d}" and sequence >= int(number))
            previous = _verify(last, key, int(number), old_digest, now, historical=True)
            if sequence == int(number):
                _verify(last, key, sequence, digest, now)
                return {**pins, _PREFIX + "DIRECTORY": str(last)}
        with TemporaryDirectory(dir=state) as temp:
            path = Path(temp) / "candidate"
            path.mkdir()
            for name in [_MANIFEST, *(f"snapshot-{kind}.jsonl.gz" for kind in _KINDS)]:
                data = _read_local(incoming / name, (1 if name == _MANIFEST else 4) << 20)
                with (path / name).open("xb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
            times = _verify(path, key, sequence, digest, now)
            _require(previous is None or all(a >= b for a, b in zip(times, previous, strict=True)))
            _flush(path)
            target = root / f"{sequence:020d}-{digest}"
            os.rename(path, target)
            _flush(root)
            return {**pins, _PREFIX + "DIRECTORY": str(target)}
    finally:
        lock.rmdir()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(stage(args.state, os.environ, datetime.now(timezone.utc)), sort_keys=True))
