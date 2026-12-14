import base64
from datetime import timedelta
import gzip
import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tests import test_nvd_assessment as fixture
from app.nvd_snapshot import supplement


def source(as_of):
    return dict(name="nvd", as_of=as_of.strftime("%Y-%m-%dT%H:%M:%SZ"),
                terms="https://nvd.nist.gov/developers/terms-of-use",
                attribution="This product uses data from the NVD API but is not endorsed or certified by the NVD.")


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        fixture.AssessmentTests.setUp(self)
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.key = Ed25519PrivateKey.generate()
        self.row["advisory_id"] = "adv"
        self.env = {"OPENASSETWATCH_NVD_SITE": "site", "OPENASSETWATCH_NVD_SEQUENCE": "3",
                    "OPENASSETWATCH_NVD_PUBLIC_KEY": self.key.public_key().public_bytes_raw().hex(),
                    "OPENASSETWATCH_NVD_DIRECTORY": str(self.root)}
        self.record = dict(vuln="CVE-2026-1234", product="cpe:a:example:client", scheme="generic",
                           source="nvd", start="2.9", start_incl=True, end="2.11", end_incl=False,
                           edition="", target="")
        self.write()

    def write(self, status="Analyzed", extra=(), manifest=None, **overrides):
        now = fixture.NOW
        files = []
        for kind, record in (("products", dict(key=self.record["product"], part="a", cpe_vendor="example",
                                                 cpe_product="client")),
                             ("vulns", dict(id=self.record["vuln"], status=status, **getattr(self, "metadata", {}))),
                             ("ranges", dict(self.record, **overrides))):
            path = self.root / ("snapshot-" + kind + ".jsonl.gz")
            records = [record, *extra] if kind == "ranges" else [record]
            data = gzip.compress(b"".join(json.dumps(r).encode()+b"\n" for r in records))
            path.write_bytes(data)
            files.append(dict(name=path.name, sha256=hashlib.sha256(data).hexdigest(), records=len(records), size=len(data)))
        fields = dict(schema="openctem.vulnfeed/v1", sequence=3, kind="snapshot",
                      created_at=(now-timedelta(hours=1)).isoformat(),
                      expires_at=(now+timedelta(hours=1)).isoformat(), files=files)
        fields.update(manifest if manifest is not None else dict(sources=[source(now-timedelta(hours=2))]))
        body = json.dumps(fields).encode()
        typ = "application/vnd.openctem.vulnfeed.manifest+json"
        sig = self.key.sign(f"DSSEv1 {len(typ)} {typ} {len(body)} ".encode()+body)
        key = hashlib.sha256(self.key.public_key().public_bytes_raw()).hexdigest()
        raw = json.dumps(dict(payloadType=typ, payload=base64.b64encode(body).decode(),
                              signatures=[dict(keyid="SHA256:"+key, sig=base64.b64encode(sig).decode())])).encode()
        (self.root / "snapshot.manifest.dsse.json").write_bytes(raw)
        self.env["OPENASSETWATCH_NVD_MANIFEST_SHA256"] = hashlib.sha256(raw).hexdigest()

    def read(self, **changes):
        with patch.dict("os.environ", self.env, clear=True):
            return supplement(self.store, "site", self.row, fixture.NOW, **changes)

    def test_bound(self):
        detail = self.read()
        self.assertEqual(detail["configuration"], "unknown")
        self.assertEqual(detail["range_evidence"], "match")
        self.assertIsNone(self.read(historical=True))
        self.env["OPENASSETWATCH_NVD_SITE"] = "other"
        self.assertIsNone(self.read())

    def test_source_age_caps_even_a_newly_signed_release(self):
        cutoff = fixture.NOW - timedelta(days=7) + timedelta(minutes=1)
        self.write(manifest={"sources": [source(cutoff)]})
        detail = self.read()
        self.assertEqual(detail["source_as_of"], cutoff)
        self.assertEqual(detail["expires"], cutoff + timedelta(days=7))
        self.assertEqual(detail["manifest_expires"], fixture.NOW + timedelta(hours=1))
        self.assertEqual(detail["configuration"], "unknown")
        self.assertEqual(detail["range_evidence"], "match")

    def test_invalid_source_metadata_cannot_supply_range_or_tree_evidence(self):
        valid = source(fixture.NOW-timedelta(hours=1))
        invalid = [
            {}, {"sources": []}, {"sources": [valid, valid]}, {"sources": [valid, dict(valid, name="cve5")]},
            {"sources": [valid], "created_at": "2026-12-13 23:00:00Z"},
            {"sources": [valid], "expires_at": "2026-12-14T01:00:00"},
            {"sources": [{k: v for k, v in valid.items() if k != "as_of"}]},
        ]
        invalid.extend({"sources": [dict(valid, **change)]} for change in (
            dict(name="cve5"), dict(terms="unverified"), dict(attribution="missing"),
            dict(as_of="2026-12-13T23:00:00"), dict(as_of="2026-12-13T23:00:01Z"),
            dict(as_of="2026-12-14T00:01:00Z"), dict(as_of="2026-12-07T00:00:00Z"),
            dict(as_of="2026-12-04T00:00:00Z"), dict(as_of=None)))
        for metadata in invalid:
            with self.subTest(metadata=metadata):
                self.write(manifest=metadata)
                self.assertEqual(self.read(), {"configuration": "unknown", "reason": "no-verified-configuration"})
        self.store.applicability_snapshot.assert_not_called()

    def test_alternatives_use_one_current_snapshot(self):
        self.write(start="1", end="2", extra=[self.record])
        detail = self.read()
        self.assertEqual(detail["configuration"], "unknown")
        self.assertEqual(detail["range_evidence"], "match")
        self.store.applicability_snapshot.assert_called_once()

    def test_flattened_two_vulnerable_products_cannot_prove_and(self):
        # Both positive nodes survive flattening without a condition field.
        other = dict(self.record, product="cpe:a:example:server")
        self.write(extra=[other])
        detail = self.read()
        self.assertEqual(detail["configuration"], "unknown")
        self.assertEqual(detail["reason"], "range-only-no-configuration-tree")
        self.assertEqual(detail["range_evidence"], "match")
        self.assertEqual(detail["revision"], "sha256:" + self.env["OPENASSETWATCH_NVD_MANIFEST_SHA256"])
        nodes = [
            dict(operator="OR", cpeMatch=[dict(
                vulnerable=True, criteria=f"cpe:2.3:a:example:{name}:*:*:*:*:*:*:*:*",
                versionStartIncluding="2.9", versionEndExcluding="2.11")])
            for name in ("client", "server")
        ]
        self.metadata = dict(configurations=[dict(operator="AND", nodes=nodes)])
        self.write(extra=[other])
        self.assertEqual(self.read()["configuration"], "unknown")
        self.metadata = dict(configurations=[dict(operator="AND", nodes=nodes[:1])])
        self.write()
        self.assertEqual(self.read()["configuration"], "match")

    def test_version_drift_inside_matching_range(self):
        persisted = dict(self.row, component_normalized_version="2.9", evaluated_version="2.9")
        self.store.applicability_snapshot.return_value = (
            {"total": 1, "items": [persisted]}, dict(self.current, normalized_version="2.9"))
        self.assertEqual(self.read()["configuration"], "unknown")

    def test_signed_tree_blocks_prerequisite_loss(self):
        target = dict(vulnerable=True, criteria="cpe:2.3:a:example:client:*:*:*:*:*:*:*:*",
                      versionStartIncluding="2.9", versionEndExcluding="2.11")
        env = dict(vulnerable=False, criteria="cpe:2.3:o:vendor:os:*:*:*:*:*:*:*:*")
        nodes = [dict(operator="OR", cpeMatch=[target]), dict(operator="OR", cpeMatch=[env])]
        config = dict(operator="AND", nodes=nodes)
        self.metadata = dict(configurations=[config])
        self.write()
        self.assertEqual(self.read()["configuration"], "unknown")
        config["operator"] = "OR"
        self.write()
        self.assertEqual(self.read()["configuration"], "match")
        for changes in (dict(negate=True), dict(operator="XOR"), dict(nodes=[]), dict(nodes=nodes * 33)):
            with self.subTest(changes=changes), patch.dict(config, changes):
                self.write()
                self.assertEqual(self.read()["configuration"], "unknown")
        for changes in (dict(vulnerable=False), dict(versionStartIncluding="2.8"),
                        dict(versionEndIncluding="2.11"), dict(criteria=env["criteria"])):
            with self.subTest(changes=changes), patch.dict(target, changes):
                self.write()
                self.assertEqual(self.read()["configuration"], "unknown")

    def test_no_widening(self):
        for case in [dict(status="Rejected"), dict(condition="o:vendor:platform"), dict(target="windows"),
                     dict(source="cve5"), dict(end="2.10")]:
            self.write(**case)
            self.assertEqual(self.read()["configuration"], "unknown")

    def test_pin_expiry_and_corruption(self):
        self.env["OPENASSETWATCH_NVD_SEQUENCE"] = "4"
        self.assertEqual(self.read()["configuration"], "unknown")
        self.env["OPENASSETWATCH_NVD_SEQUENCE"] = "3"
        with patch.dict("os.environ", self.env, clear=True):
            result = supplement(self.store, "site", self.row, fixture.NOW+timedelta(hours=1))
            self.assertEqual(result["configuration"], "unknown")
        (self.root / "snapshot-ranges.jsonl.gz").write_bytes(b"wrong")
        self.assertEqual(self.read()["configuration"], "unknown")
        self.store.applicability_snapshot.assert_not_called()

    def test_invalid_signature_even_after_digest_update(self):
        path = self.root / "snapshot.manifest.dsse.json"
        envelope = json.loads(path.read_bytes())
        envelope["signatures"][0]["sig"] = base64.b64encode(bytes(64)).decode()
        raw = json.dumps(envelope).encode()
        path.write_bytes(raw)
        self.env["OPENASSETWATCH_NVD_MANIFEST_SHA256"] = hashlib.sha256(raw).hexdigest()
        self.assertEqual(self.read()["configuration"], "unknown")
        self.store.applicability_snapshot.assert_not_called()
