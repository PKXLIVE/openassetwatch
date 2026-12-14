import base64
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.product_identity import ProductMappingError, apply_product_identities, load_configured_product_mappings
from app.vulnerability_matching import identity_basis, identity_basis_key, match_component

TYPE = "application/vnd.openctem.vulnfeed.aliases+json"


class SignedAliases(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.key = Ed25519PrivateKey.generate()
        self.now = datetime.now(timezone.utc)
        self.row = dict(ecosystem="generic", normalized_name="reader", vendor="Example",
                        architecture="amd64", asset_platform="windows")
        self.mapping = dict(mapping_id="pmap-reader", revision=1, status="reviewed",
                            observed=dict(ecosystem="generic", publisher="Example", name="Reader",
                                          platforms=["windows"], architectures=["amd64"], alias_cpe="a:old:reader"),
                            canonical=dict(vendor="example", product="reader"), source="controlled",
                            reviewer_basis="test", reviewed_at=self.now.isoformat())
        self.mapping_path = self.root / "mapping.json"
        self.env = {"OPENASSETWATCH_PRODUCT_MAPPINGS_PATH":str(self.mapping_path)}
        self.entry = dict(kind="cpe", value="a:old:reader", target="a:example:reader", basis="curated", support=1)
        self.write([self.entry])

    def write(self, entries, hours=1):
        self.mapping_path.write_text(json.dumps(dict(schema_version="oaw.product-mappings.v1",
            catalog_version="test", mappings=[self.mapping])), encoding="utf8")
        compressed = gzip.compress(b"".join(json.dumps(item).encode()+b"\n" for item in entries))
        name = "aliases.jsonl.gz"
        (self.root / name).write_bytes(compressed)
        (self.root / "aliases-state.jsonl.gz").write_bytes(compressed)
        record = dict(name=name, sha256=hashlib.sha256(compressed).hexdigest(), size=len(compressed), records=len(entries))
        payload = json.dumps(dict(schema="openctem.vulnfeed.aliases/v1", sequence=5, version=4,
                created_at=(self.now-timedelta(hours=2)).isoformat(), expires_at=(self.now+timedelta(hours=hours)).isoformat(),
                files=[record, dict(record,name="aliases-state.jsonl.gz")], stats={})).encode()
        public = self.key.public_key().public_bytes_raw()
        sig = self.key.sign(f"DSSEv1 {len(TYPE)} {TYPE} {len(payload)} ".encode()+payload)
        envelope = json.dumps(dict(payloadType=TYPE,payload=base64.b64encode(payload).decode(),
            signatures=[dict(keyid="SHA256:"+hashlib.sha256(public).hexdigest(),sig=base64.b64encode(sig).decode())])).encode()
        (self.root/"aliases.manifest.dsse.json").write_bytes(envelope)
        self.env.update(OPENASSETWATCH_ALIAS_PUBLIC_KEY=public.hex(), OPENASSETWATCH_ALIAS_SEQUENCE="5",
                        OPENASSETWATCH_ALIAS_MAPPING_SHA256=hashlib.sha256(self.mapping_path.read_bytes()).hexdigest(),
                        OPENASSETWATCH_ALIAS_MANIFEST_SHA256=hashlib.sha256(envelope).hexdigest())

    def resolve(self, **changes):
        return apply_product_identities([{**self.row, **changes}], load_configured_product_mappings(self.env))[0]

    def test_bound(self):
        self.assertEqual(self.resolve()["reviewed_product"]["mapping_ref"], "pmap-reader@r1")
        for field in ("vendor","asset_platform","architecture"):
            self.assertNotIn("reviewed_product", self.resolve(**{field:None}))

    def test_signed_identity_reaches_assessment(self):
        component = dict(self.resolve(), site_id="s", asset_id="a", component_id="cmp_"+"1"*32,
                         source_type="endpoint-collector", normalized_version="1.0", freshness="fresh", active=True)
        affected = dict(ecosystem="generic", vendor="example", normalized_name="reader",
                        architectures=["amd64"], platforms=["windows"], exact_versions=["1.0"],
                        affected_id="aff_"+"a"*32, advisory_id="adv_"+"b"*32)
        self.assertEqual(identity_basis(component)["mapping"]["alias_digest"],
                         self.env["OPENASSETWATCH_ALIAS_MANIFEST_SHA256"])
        self.assertEqual(match_component(component, affected).match_status, "affected")

    def test_release_key_bounds(self):
        self.write([self.entry, dict(self.entry, value="a:other:foo~bar")])
        self.assertIn("reviewed_product", self.resolve())
        for vendor in ("-", "*", "UPPER", "a?", "x\x7f", "é"*65):
            key = f"a:{vendor}:reader"
            self.mapping["observed"]["alias_cpe"] = key
            self.write([dict(self.entry, value=key)])
            with self.subTest(vendor=vendor), self.assertRaises(ProductMappingError):
                self.resolve()

    def test_architecture_scope_must_be_explicit(self):
        scope = self.mapping["observed"]
        scope["architectures"] = []
        self.write([self.entry])
        with self.assertRaises(ProductMappingError):
            self.resolve(architecture=None)
        scope["architecture_independent"] = True
        self.write([self.entry])
        result = self.resolve(architecture=None)
        self.assertIn("reviewed_product", result)
        self.assertIsNone(result["architecture"])
        scope["architectures"] = ["amd64"]
        self.write([self.entry])
        with self.assertRaises(ProductMappingError):
            self.resolve()

    def test_rotated_manifest_requires_new_assessment_proof(self):
        before = identity_basis_key(identity_basis(self.resolve()))
        self.write([self.entry, dict(self.entry, value="a:older:reader")])
        after = identity_basis_key(identity_basis(self.resolve()))
        self.assertNotEqual(before, after)
        self.assertEqual(before["mapping"]["reviewed_product"], after["mapping"]["reviewed_product"])

    def test_denied(self):
        with self.assertRaises(ProductMappingError):
            load_configured_product_mappings(dict(self.env, OPENASSETWATCH_PRODUCT_MAPPINGS_PATH=""))
        for key in ("PUBLIC_KEY","MANIFEST_SHA256","SEQUENCE","MAPPING_SHA256"):
            with self.subTest(key=key), self.assertRaises(ProductMappingError):
                load_configured_product_mappings(dict(self.env, **{"OPENASSETWATCH_ALIAS_"+key:"0"}))
        (self.root/"aliases.jsonl.gz").write_bytes(b"changed")
        with self.assertRaises(ProductMappingError):
            self.resolve()

    def test_invalid_signature_under_recomputed_pin(self):
        path = self.root/"aliases.manifest.dsse.json"
        env = json.loads(path.read_bytes())
        env["signatures"][0]["sig"] = base64.b64encode(bytes(64)).decode()
        path.write_bytes(json.dumps(env).encode())
        self.env["OPENASSETWATCH_ALIAS_MANIFEST_SHA256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        with self.assertRaises(ProductMappingError):
            self.resolve()

    def test_conflict_expiry_and_learning(self):
        for entries, hours in [([self.entry],-1), ([dict(self.entry,basis="learned")],1),
                               ([self.entry,dict(self.entry,target="a:other:reader")],1),
                               ([dict(self.entry,target="a:other:reader")],1)]:
            self.write(entries,hours)
            with self.assertRaises(ProductMappingError):
                self.resolve()
