"""Unit tests for the router connector framework (EXPERIMENTAL): sealing, snapshot validation, provider loading,
identifier handling and the canonical mapping. PostgreSQL behavior is in ``test_router_connectors_postgres``."""

from __future__ import annotations

import os
import secrets
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from app import router_connectors as framework
from app.canonical_ingestion import CanonicalInventoryEnvelope
from app.router_connectors_secrets import (
    KEY_FILE_ENV,
    SealedValueInvalid,
    SealingUnavailable,
    SessionSealer,
    load_sealer,
)
from app.router_connectors_store import RouterConnectorError, _valid_login, mask_login, router_envelope

IDS = dict(connector_id="rtc_" + "a" * 32, site_id="site-a", provider="synthetic-mesh", generation="rcs_" + "b" * 32)


class SealingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sealer = SessionSealer(secrets.token_bytes(32))

    def test_round_trip_and_ciphertext_hides_the_session(self) -> None:
        sealed = self.sealer.seal("session-token|value", **IDS)
        self.assertNotIn(b"session-token", sealed)
        self.assertEqual(self.sealer.open(sealed, **IDS), "session-token|value")

    def test_sealed_value_is_bound_to_its_record(self) -> None:
        sealed = self.sealer.seal("session-token", **IDS)
        for field, other in (("connector_id", "rtc_" + "c" * 32), ("site_id", "site-b"),
                             ("provider", "other"), ("generation", "rcs_" + "d" * 32)):
            with self.subTest(field=field), self.assertRaises(SealedValueInvalid):
                self.sealer.open(sealed, **{**IDS, field: other})

    def test_tampering_and_wrong_key_are_refused(self) -> None:
        sealed = bytearray(self.sealer.seal("session-token", **IDS))
        sealed[-1] ^= 1
        with self.assertRaises(SealedValueInvalid):
            self.sealer.open(bytes(sealed), **IDS)
        with self.assertRaises(SealedValueInvalid):
            SessionSealer(secrets.token_bytes(32)).open(self.sealer.seal("x" * 10, **IDS), **IDS)
        with self.assertRaises(SealedValueInvalid):
            self.sealer.open(b"\x02" + b"\x00" * 40, **IDS)

    def test_repr_never_shows_the_key(self) -> None:
        self.assertEqual(repr(self.sealer), "SessionSealer(key_hidden)")

    def test_missing_or_malformed_key_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "key"
            previous = os.environ.get(KEY_FILE_ENV)
            os.environ[KEY_FILE_ENV] = str(path)
            try:
                with self.assertRaises(SealingUnavailable):
                    load_sealer()
                path.write_text("not-hex" * 10, encoding="ascii")
                with self.assertRaises(SealingUnavailable):
                    load_sealer()
                path.write_text("ab" * 16, encoding="ascii")
                with self.assertRaises(SealingUnavailable):
                    load_sealer()
                path.write_text(secrets.token_hex(32) + "\n", encoding="ascii")
                self.assertIsInstance(load_sealer(), SessionSealer)
            finally:
                if previous is None:
                    os.environ.pop(KEY_FILE_ENV, None)
                else:
                    os.environ[KEY_FILE_ENV] = previous


class SnapshotValidationTests(unittest.TestCase):
    def test_synthetic_snapshot_validates(self) -> None:
        provider = framework.SyntheticProvider()
        snapshot = framework.validate_snapshot(provider.collect("synthetic-session", "net-1001"), network_ref="net-1001")
        self.assertEqual(snapshot["schema_version"], "oaw.router-snapshot.v1")
        self.assertEqual(len(snapshot["devices"]), 2)
        self.assertEqual(snapshot["devices"][1]["hostname"], None)
        self.assertEqual(snapshot["devices"][1]["nickname"], "Printer")
        self.assertIsNone(snapshot["upnp_mappings"])
        self.assertEqual(snapshot["unsupported"], ["upnp-mappings"])

    def test_unknown_and_wrong_typed_values_become_unknown_not_invented(self) -> None:
        snapshot = framework.validate_snapshot({
            "network": {"name": 42, "upnp_enabled": "yes", "gateway_ip": "999.1.1.1", "extra": "dropped"},
            "devices": [
                {"mac": "01:00:5e:00:00:01", "ip": "127.0.0.1", "online": 1, "connection_type": "fiber",
                 "hostname": "bad\x00name", "secret": "dropped"},
                {"mac": "02-00-5E-10-00-20", "ip": "fe80::1%eth0", "ips": ["192.0.2.5", "224.0.0.1"]},
                {"mac": "02:00:5e:10:00:20", "ip": "192.0.2.99"},
                "not-an-object",
            ],
            "unsupported": ["upnp-mappings", "made-up"],
        }, network_ref="n1")
        self.assertIsNone(snapshot["network"]["name"])
        self.assertIsNone(snapshot["network"]["upnp_enabled"])
        self.assertIsNone(snapshot["network"]["gateway_ip"])
        self.assertNotIn("extra", snapshot["network"])
        first, second = snapshot["devices"]
        self.assertEqual((first["mac"], first["ip"], first["online"], first["connection_type"], first["hostname"]),
                         (None, None, None, None, None))
        self.assertNotIn("secret", first)
        self.assertEqual(second["mac"], "02:00:5e:10:00:20")
        self.assertEqual(second["ip"], "192.0.2.5")  # first valid address; the multicast one is dropped
        self.assertEqual(len(snapshot["devices"]), 2)  # the repeated MAC is dropped
        self.assertEqual(snapshot["unsupported"], ["upnp-mappings"])

    def test_odd_values_become_unknown_instead_of_failing_the_snapshot(self) -> None:
        snapshot = framework.validate_snapshot({
            "devices": [{"mac": "02:00:5e:10:00:30", "last_seen": "9999-12-31T23:59:59-01:00"}],
            "unsupported": [["unhashable"], {"x": 1}, "upnp-mappings"],
        }, network_ref="n1")
        self.assertIsNone(snapshot["devices"][0]["last_seen"])
        self.assertEqual(snapshot["unsupported"], ["upnp-mappings"])

    def test_oversized_collections_are_refused(self) -> None:
        with self.assertRaises(framework.ProviderError) as caught:
            framework.validate_snapshot({"devices": [{}] * (framework.MAX_DEVICES + 1)}, network_ref="n1")
        self.assertEqual(caught.exception.code, "too_many_devices")
        with self.assertRaises(framework.ProviderError):
            framework.validate_snapshot([], network_ref="n1")


class RegistryTests(unittest.TestCase):
    def test_nothing_is_offered_by_default(self) -> None:
        self.assertEqual(framework.build_registry({}).providers, {})

    def test_synthetic_provider_requires_its_explicit_flag(self) -> None:
        registry = framework.build_registry({framework.SYNTHETIC_ENV: "1"})
        self.assertEqual([d["provider_id"] for d in registry.descriptors()], ["synthetic-mesh"])

    def test_modules_load_only_by_name_from_the_provider_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "good_provider.py").write_text(
                "from app.router_connectors import SyntheticProvider, ProviderDescriptor\n"
                "class P(SyntheticProvider):\n"
                "    def descriptor(self):\n"
                "        d = super().descriptor()\n"
                "        return ProviderDescriptor('lab-mesh', 'Lab', d.sign_in, '', d.capabilities, d.unsupported,\n"
                "                                  'experimental-unofficial')\n"
                "PROVIDER = P()\n", encoding="utf-8")
            env = {framework.PROVIDER_DIR_ENV: directory, framework.PROVIDERS_ENV: "good_provider"}
            self.assertIn("lab-mesh", framework.build_registry(env).providers)
            for name in ("../good_provider", "good-provider", "missing_provider"):
                with self.subTest(name=name), self.assertRaises((ValueError, FileNotFoundError, OSError)):
                    framework.build_registry({**env, framework.PROVIDERS_ENV: name})

    def test_duplicate_and_undeclared_capabilities_are_refused(self) -> None:
        registry = framework.ProviderRegistry()
        registry.register(framework.SyntheticProvider())
        with self.assertRaises(ValueError):
            registry.register(framework.SyntheticProvider())

        class Overclaiming(framework.SyntheticProvider):
            def descriptor(self):
                d = super().descriptor()
                return framework.ProviderDescriptor("over", "Over", d.sign_in, "", frozenset({"reboot"}),
                                                    frozenset(), "synthetic")

        with self.assertRaises(ValueError):
            framework.ProviderRegistry().register(Overclaiming())

    def test_contract_has_no_mutating_operation(self) -> None:
        operations = {name for name in dir(framework.RouterProvider) if not name.startswith("_")}
        self.assertEqual(operations, {"descriptor", "start_sign_in", "complete_sign_in", "list_networks", "collect",
                                      "sign_out"})


class IdentifierTests(unittest.TestCase):
    def test_masking_never_reveals_the_identifier(self) -> None:
        self.assertEqual(mask_login("person@example.com"), "p***@example.com")
        self.assertEqual(mask_login("+1 (555) 010-2299"), "***99")
        self.assertNotIn("555", mask_login("+15550102299"))

    def test_login_validation(self) -> None:
        self.assertEqual(_valid_login(" person@example.com "), "person@example.com")
        self.assertEqual(_valid_login("+1 (555) 010-2299"), "+15550102299")
        for bad in ("", "not an address", "a@b", 12345, "x" * 300 + "@example.com"):
            with self.subTest(bad=bad), self.assertRaises(RouterConnectorError):
                _valid_login(bad)


class CanonicalMappingTests(unittest.TestCase):
    def test_router_snapshot_maps_to_bound_router_authority(self) -> None:
        snapshot = framework.validate_snapshot(
            framework.SyntheticProvider().collect("synthetic-session", "net-1001"), network_ref="net-1001")
        snapshot["devices"].append({**snapshot["devices"][0], "mac": None})
        row = {"connector_id": IDS["connector_id"], "site_id": "site-a", "provider": "synthetic-mesh",
               "network_ref": "net-1001", "session_generation": IDS["generation"]}
        at = datetime(2026, 12, 29, tzinfo=timezone.utc)
        envelope = router_envelope(row=row, snapshot=snapshot, snapshot_id="rsn_" + "e" * 32, collected_at=at)
        self.assertIsInstance(envelope, CanonicalInventoryEnvelope)
        self.assertEqual((envelope.source_authority, envelope.adapter_type, envelope.trust_rank,
                          envelope.authentication_class, envelope.credential_id, envelope.bound_identity_id),
                         ("authenticated-router-connector", "router-connector", 70, "bound-credential",
                          IDS["generation"], IDS["connector_id"]))
        # Same identifier form the passive sensor uses, so evidence converges instead of duplicating assets.
        self.assertEqual([a.asset_id for a in envelope.assets],
                         ["mac-02005e100001", "mac-02005e100010", "mac-02005e100011"])
        self.assertEqual(envelope.assets[0].category, "network-infrastructure")
        self.assertTrue(all(e.protocol == "router-connector" for a in envelope.assets for e in a.evidence))
        payload = envelope.persistence_payload()
        self.assertEqual((payload["observation_source"], payload["sensor_type"], payload["confidence"]),
                         ("router-connector", "router-connector", 0.6))
        self.assertEqual(payload["assets"][1]["router_provenance"]["provider"], "synthetic-mesh")

    def test_router_authority_ranks_below_passive_sensor(self) -> None:
        from app.canonical_ingestion_store import should_replace_asset_authority

        now = datetime.now(timezone.utc)
        self.assertFalse(should_replace_asset_authority(current_trust_rank=75, current_observed_at=now,
                                                        incoming_trust_rank=70, incoming_observed_at=now))
        self.assertTrue(should_replace_asset_authority(current_trust_rank=25, current_observed_at=now,
                                                       incoming_trust_rank=70, incoming_observed_at=now))

    def test_every_canonical_adapter_has_an_admission_limit(self) -> None:
        from typing import get_args

        from app.canonical_ingestion_store import CANONICAL_ADMISSION_LIMITS

        adapters = set(get_args(CanonicalInventoryEnvelope.model_fields["adapter_type"].annotation))
        self.assertEqual(adapters, set(CANONICAL_ADMISSION_LIMITS))

    def test_snapshot_without_unicast_macs_admits_nothing(self) -> None:
        snapshot = framework.validate_snapshot({"devices": [{"ip": "192.0.2.7"}]}, network_ref="n1")
        row = {"connector_id": IDS["connector_id"], "site_id": "site-a", "provider": "p", "network_ref": "n1",
               "session_generation": IDS["generation"]}
        self.assertIsNone(router_envelope(row=row, snapshot=snapshot, snapshot_id="rsn_" + "f" * 32,
                                          collected_at=datetime.now(timezone.utc)))


if __name__ == "__main__":
    unittest.main()
