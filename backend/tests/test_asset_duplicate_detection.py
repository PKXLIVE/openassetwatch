"""Deterministic duplicate-candidate detection. Pure functions; no database."""

import unittest
from datetime import datetime, timezone

from app.asset_duplicate_detection import (
    DETECTOR_VERSION,
    AssetFacts,
    DetectionCapacityError,
    detect_candidates,
    evaluate_pair,
    normalize_hostname,
    normalize_mac,
)

SEEN = datetime(2026, 12, 1, tzinfo=timezone.utc)


def asset(asset_id, *, hostname=None, ip=None, mac=None, agent=None, os=None):
    return AssetFacts(asset_id=asset_id, hostname=hostname, primary_ip=ip, mac=mac, source_agent_id=agent,
                      os=os, platform=None, last_seen_at=SEEN)


class NormalizationTests(unittest.TestCase):
    def test_mac_forms_normalize_and_unusable_values_are_dropped(self):
        self.assertEqual(normalize_mac("00-1A-2B-3C-4D-5E"), ("001a2b3c4d5e", "universal"))
        self.assertEqual(normalize_mac("001a.2b3c.4d5e"), ("001a2b3c4d5e", "universal"))
        self.assertEqual(normalize_mac("02:00:00:00:00:01"), ("020000000001", "local"))
        for unusable in (None, "", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "zz:00:00:00:00:00",
                         "00:1a:2b:3c:4d", "00:1a:2b:3c:4d:5e:6f"):
            self.assertIsNone(normalize_mac(unusable), unusable)

    def test_hostnames_compare_by_short_lowercase_label_and_generic_names_are_ignored(self):
        self.assertEqual(normalize_hostname("Laptop-7.corp.example."), "laptop-7")
        self.assertEqual(normalize_hostname("LAPTOP-7"), "laptop-7")
        for generic in (None, "", "localhost", "Android", "iPhone", "unknown", "10.0.0.4", "00:1a:2b:3c:4d:5e",
                        "a" * 64, "bad host", "-"):
            self.assertIsNone(normalize_hostname(generic), generic)


class PairEvaluationTests(unittest.TestCase):
    def test_ip_reuse_alone_is_never_a_candidate(self):
        self.assertIsNone(evaluate_pair(asset("a", ip="10.0.0.5"), asset("b", ip="10.0.0.5")))
        # Different devices that happened to hold the same DHCP lease and report different names.
        self.assertIsNone(evaluate_pair(asset("a", ip="10.0.0.5", hostname="printer"),
                                        asset("b", ip="10.0.0.5", hostname="nas")))

    def test_shared_universal_mac_is_a_high_confidence_candidate_with_reasons(self):
        pair = evaluate_pair(asset("mac-001a2b3c4d5e", mac="00:1a:2b:3c:4d:5e", ip="10.0.0.5"),
                             asset("laptop-7", hostname="laptop-7", mac="00-1A-2B-3C-4D-5E", ip="10.0.0.5"))
        self.assertEqual(pair.confidence, "high")
        self.assertEqual([s.code for s in pair.signals], ["same-hardware-address", "same-primary-ip"])
        self.assertEqual(pair.conflicts, ())
        self.assertFalse(pair.blocking)
        self.assertEqual((pair.asset_a, pair.asset_b), ("laptop-7", "mac-001a2b3c4d5e"))

    def test_shared_endpoint_agent_is_high_confidence(self):
        pair = evaluate_pair(asset("x", agent="agt-1", hostname="h1"), asset("y", agent="agt-1"))
        self.assertEqual(pair.confidence, "high")
        self.assertIn("same-endpoint-agent", [s.code for s in pair.signals])

    def test_distinct_enrolled_agents_block_the_pair_even_with_matching_names(self):
        pair = evaluate_pair(asset("x", agent="agt-1", hostname="desk"), asset("y", agent="agt-2", hostname="desk"))
        self.assertTrue(pair.blocking)
        self.assertIn("distinct-endpoint-agent", [c.code for c in pair.conflicts])

    def test_distinct_hardware_addresses_need_acknowledgement_and_lower_confidence(self):
        pair = evaluate_pair(asset("x", hostname="laptop-7", mac="00:1a:2b:3c:4d:5e"),
                             asset("y", hostname="laptop-7", mac="00:1a:2b:3c:4d:5f"))
        self.assertEqual(pair.confidence, "low")
        self.assertFalse(pair.blocking)
        self.assertTrue(pair.requires_acknowledgement)
        self.assertEqual([c.code for c in pair.conflicts], ["distinct-hardware-address"])

    def test_randomized_mac_alone_is_low_confidence(self):
        pair = evaluate_pair(asset("x", mac="02:00:00:00:00:01"), asset("y", mac="02-00-00-00-00-01"))
        self.assertEqual(pair.confidence, "low")
        self.assertEqual([s.code for s in pair.signals], ["same-randomized-hardware-address"])

    def test_hostname_with_ip_corroboration_is_medium(self):
        pair = evaluate_pair(asset("x", hostname="nas.local", ip="10.0.0.9"), asset("y", hostname="NAS", ip="10.0.0.9"))
        self.assertEqual(pair.confidence, "medium")

    def test_digest_is_order_independent_and_changes_with_evidence(self):
        a, b = asset("x", hostname="nas", ip="10.0.0.9"), asset("y", hostname="nas", ip="10.0.0.9")
        self.assertEqual(evaluate_pair(a, b).evidence_digest, evaluate_pair(b, a).evidence_digest)
        moved = asset("y", hostname="nas", ip="10.0.0.10")
        self.assertNotEqual(evaluate_pair(a, b).evidence_digest, evaluate_pair(a, moved).evidence_digest)
        self.assertRegex(evaluate_pair(a, b).evidence_digest, r"^[0-9a-f]{64}$")

    def test_address_derived_hostnames_are_not_identity(self):
        for name in ("ip-10-0-0-5", "ip-10-0-0-5.ec2.internal", "192-168-1-5", "dhcp-10-1-2-3", "host10.0.0.5"):
            self.assertIsNone(normalize_hostname(name), name)
        self.assertIsNone(evaluate_pair(asset("i-1", hostname="ip-10-0-0-5.ec2.internal", ip="10.0.0.5"),
                                        asset("i-2", hostname="ip-10-0-0-5.ec2.internal", ip="10.0.0.5")))

    def test_same_short_name_in_different_domains_is_a_conflict_not_a_match(self):
        pair = evaluate_pair(asset("x", hostname="web.prod.corp", agent="agt-9"),
                             asset("y", hostname="web.dev.corp", agent="agt-9"))
        self.assertNotIn("same-hostname", [s.code for s in pair.signals])
        self.assertIn("distinct-hostname", [c.code for c in pair.conflicts])
        self.assertIsNone(evaluate_pair(asset("x", hostname="web.prod.corp"), asset("y", hostname="web.dev.corp")))
        # A bare name matches a qualified one: the domain is simply unknown on one side.
        self.assertIsNotNone(evaluate_pair(asset("x", hostname="web"), asset("y", hostname="web.prod.corp")))

    def test_uncorroborated_shared_hardware_address_is_medium(self):
        pair = evaluate_pair(asset("x", mac="00:1a:2b:3c:4d:5e", ip="10.0.0.1"),
                             asset("y", mac="00:1a:2b:3c:4d:5e", ip="10.0.0.2"))
        self.assertEqual(pair.confidence, "medium")

    def test_same_asset_is_not_a_pair(self):
        with self.assertRaises(ValueError):
            evaluate_pair(asset("x", hostname="nas"), asset("x", hostname="nas"))


class SiteDetectionTests(unittest.TestCase):
    def test_detection_is_deterministic_and_ignores_ip_only_clusters(self):
        assets = [
            asset("agent-host", hostname="laptop-7", agent="agt-1", mac="00:1a:2b:3c:4d:5e", ip="10.0.0.5"),
            asset("passive-mac", mac="00:1a:2b:3c:4d:5e", ip="10.0.0.5"),
            asset("printer", hostname="printer", ip="10.0.0.6"),
            asset("other-printer", hostname="copier", ip="10.0.0.6"),
        ]
        first = detect_candidates("site-a", assets)
        second = detect_candidates("site-a", list(reversed(assets)))
        self.assertEqual([c.candidate_id for c in first], [c.candidate_id for c in second])
        self.assertEqual([(c.asset_a, c.asset_b) for c in first], [("agent-host", "passive-mac")])
        self.assertRegex(first[0].candidate_id, r"^adc_[0-9a-f]{32}$")

    def test_candidate_ids_are_site_scoped(self):
        pair = [asset("a", mac="00:1a:2b:3c:4d:5e"), asset("b", mac="00:1a:2b:3c:4d:5e")]
        self.assertNotEqual(detect_candidates("site-a", pair)[0].candidate_id,
                            detect_candidates("site-b", pair)[0].candidate_id)

    def test_oversized_shared_key_groups_are_ambiguous_not_merged(self):
        crowd = [asset(f"h{i}", hostname="gateway") for i in range(40)]
        self.assertEqual(detect_candidates("site-a", crowd), [])

    def test_capacity_is_bounded(self):
        with self.assertRaises(DetectionCapacityError):
            detect_candidates("site-a", [asset(f"h{i}") for i in range(5001)])

    def test_duplicate_asset_ids_are_refused(self):
        with self.assertRaises(ValueError):
            detect_candidates("site-a", [asset("a"), asset("a")])

    def test_detector_version_is_recorded(self):
        self.assertTrue(DETECTOR_VERSION.startswith("oaw.asset-duplicates."))


if __name__ == "__main__":
    unittest.main()
