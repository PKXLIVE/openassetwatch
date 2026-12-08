from __future__ import annotations

import json
import unittest
from datetime import datetime, timezone

from app.critical_exposure import (
    PACKET_RUBRIC,
    evaluation_packet,
    packet_digest,
    project_exposure,
    rank_exposures,
)


AS_OF = datetime(2026, 12, 8, 4, 0, tzinfo=timezone.utc)
FINDING = "fnd_" + "a" * 32
COMPONENT = "cmp_" + "1" * 32
MATCH = "vmt_" + "2" * 32
OBSERVATION = "cpv_" + "4" * 32
KEV_RECORD = "kev_" + "5" * 32


def decision(**updates):
    value = {
        "finding_id": FINDING,
        "site_id": "site-sensitive-alpha",
        "asset_id": "host-alice-laptop",
        "finding_rule_id": "vulnerable-component",
        "ruleset_version": "oaw.decision.rules.v2",
        "decision_state": "current",
        "decision_rule_id": "known-exploited",
        "action_band": "act-now",
        "urgency": "immediate",
        "severity": "critical",
        "evidence_freshness": "fresh",
        "exploitation_status": "known-exploited",
        "asset_importance": "high",
        "reason_codes": ["VULNERABILITY_CONFIRMED", "EXPLOITATION_KNOWN"],
        "verification_required": False,
        "uncertainty_present": False,
        "input_digest": "d" * 64,
        "evaluated_at": AS_OF,
    }
    value.update(updates)
    return value


def finding(**updates):
    value = {
        "finding_id": FINDING,
        "site_id": "site-sensitive-alpha",
        "asset_id": "host-alice-laptop",
        "recommendation": "Review and test upgrade to 2.49.1 on host-alice-laptop.",
        "evidence": [
            {"evidence_ref": MATCH, "evidence_type": "vulnerability-match", "freshness": "fresh"},
            {"evidence_ref": COMPONENT, "evidence_type": "normalized-component", "freshness": "fresh"},
            {"evidence_ref": KEV_RECORD, "evidence_type": "kev-prioritization", "freshness": "fresh"},
        ],
    }
    value.update(updates)
    return value


def match(**updates):
    value = {
        "match_id": MATCH,
        "component_id": COMPONENT,
        "component_name": "Git",
        "vendor": "The Git Development Community",
        "ecosystem": "generic",
        "match_status": "affected",
        "match_confidence": 0.9,
        "matched_identifier": "reviewed-product:git-scm/git@pmap-git-for-windows@r1",
        "installed_version": "2.49.0",
        "affected_range": ">=2.0.0, <2.49.1",
        "fixed_version": "2.49.1",
        "advisory_id": "adv_" + "3" * 32,
        "source": "controlled-fixture",
        "source_record_id": "OAW-SYNTHETIC-2099-0001",
        "modified_at": datetime(2026, 12, 1, tzinfo=timezone.utc),
        "advisory_checksum": "c" * 64,
        "severity": "critical",
        "cvss": 9.1,
        "engine_version": "oaw.vulnerabilities.v1",
        "reason_codes": ["reviewed-product-mapping-match", "installed-version-in-affected-range"],
        "evidence_ids": [OBSERVATION, COMPONENT, "adv_" + "3" * 32],
    }
    value.update(updates)
    return value


def asset(**updates):
    value = {
        "asset_id": "host-alice-laptop",
        "hostname": "alice-laptop.corp.example",
        "ip_address": "10.20.30.40",
        "metadata": {"security_coverage": "covered", "owner": "alice@example.com"},
    }
    value.update(updates)
    return value


def exposure(state="internet-reachable", service="tcp/443", evidence=("exv_" + "6" * 32,)):
    return {
        "service_key": service,
        "exposure_state": state,
        "derivation_version": "oaw.exposure.derivation.v1",
        "reason_codes": ["EXPOSURE_INTERNET_REACHABLE"] if state == "internet-reachable" else ["EXPOSURE_EVIDENCE_MISSING"],
        "boundaries": [{"boundary": "internet", "status": "reachable", "evidence_ids": list(evidence)}],
    }


KEV_AVAILABLE = {"freshness": "fresh", "active_catalog": {"catalog_version": "2026.12.01"}}


def project(**overrides):
    values = {
        "decision": decision(),
        "finding": finding(),
        "match": match(),
        "asset": asset(),
        "service_exposures": [exposure()],
        "kev_status": KEV_AVAILABLE,
        "as_of": AS_OF,
    }
    values.update(overrides)
    return project_exposure(**values)


class CriticalExposureProjectionTests(unittest.TestCase):
    def test_controlled_positive_keeps_every_factor_separate(self) -> None:
        item = project()
        self.assertEqual(item["decision"]["action_band"], "act-now")
        self.assertEqual(item["software"]["product_identity"]["state"], "reviewed")
        self.assertEqual(item["software"]["product_identity"]["mapping_ref"], "pmap-git-for-windows@r1")
        self.assertEqual(item["software"]["observation_evidence_ids"], [OBSERVATION])
        self.assertEqual(item["applicability"]["match_status"], "affected")
        self.assertEqual(item["applicability"]["advisory"]["source_record_id"], "OAW-SYNTHETIC-2099-0001")
        self.assertEqual(item["exploitation"]["active"]["state"], "reported-in-kev")
        self.assertEqual(item["exploitation"]["active"]["evidence_ids"], [KEV_RECORD])
        self.assertEqual(item["exploitation"]["public_exploit"]["state"], "unknown")
        self.assertEqual(item["exploitation"]["probability"]["state"], "not-sourced")
        self.assertEqual(item["exposure"]["asset_exposure"], "internet-reachable")
        self.assertEqual(item["exposure"]["component_reachability"], "unknown")
        self.assertEqual(item["controls"]["configured"], "reported-present")
        self.assertEqual(item["controls"]["effectiveness"], "not-validated")
        self.assertEqual(item["impact"]["asset_importance"], "high")
        self.assertIn("2.49.1", item["remediation"]["action"])
        for code in (
            "COMPONENT_REACHABILITY_UNKNOWN",
            "CONTROL_EFFECTIVENESS_NOT_VALIDATED",
            "PUBLIC_EXPLOIT_AVAILABILITY_UNKNOWN",
            "EXPLOITATION_PROBABILITY_NOT_SOURCED",
        ):
            self.assertIn(code, item["unknowns"])
        self.assertEqual(item["as_of"], AS_OF)

    def test_absent_exposure_evidence_is_unknown_not_safe(self) -> None:
        none = project(service_exposures=[])
        self.assertEqual(none["exposure"]["asset_exposure"], "unknown")
        self.assertIn("ASSET_EXPOSURE_EVIDENCE_MISSING", none["unknowns"])
        missing = project(service_exposures=[exposure("unknown")])
        self.assertEqual(missing["exposure"]["asset_exposure"], "unknown")
        mixed = project(service_exposures=[exposure("not-reachable", "tcp/22"), exposure("unknown")])
        self.assertEqual(mixed["exposure"]["asset_exposure"], "unknown")
        reachable = project(service_exposures=[exposure("internally-reachable", "tcp/22"), exposure("unknown")])
        self.assertEqual(reachable["exposure"]["asset_exposure"], "internally-reachable")

    def test_reported_exploitation_and_catalog_absence_are_distinct(self) -> None:
        not_listed = project(
            decision=decision(exploitation_status="unknown", action_band="plan", urgency="scheduled"),
            finding=finding(evidence=finding()["evidence"][:2]),
        )
        self.assertEqual(not_listed["exploitation"]["active"]["state"], "not-in-current-kev")
        unavailable = project(
            decision=decision(exploitation_status="unknown"),
            finding=finding(evidence=finding()["evidence"][:2]),
            kev_status={"freshness": "unavailable", "active_catalog": None},
        )
        self.assertEqual(unavailable["exploitation"]["active"]["state"], "unknown")
        self.assertIn("ACTIVE_EXPLOITATION_UNKNOWN", unavailable["unknowns"])

    def test_controls_report_configuration_never_effectiveness(self) -> None:
        for metadata, configured in (
            ({"security_coverage": "missing"}, "reported-gap"),
            ({"endpoint_security": False}, "reported-gap"),
            ({}, "unknown"),
            ({"security_coverage": "covered"}, "reported-present"),
        ):
            with self.subTest(metadata=metadata):
                item = project(asset=asset(metadata=metadata))
                self.assertEqual(item["controls"]["configured"], configured)
                self.assertEqual(item["controls"]["effectiveness"], "not-validated")

    def test_unreviewed_identity_and_stale_evidence_are_uncertain(self) -> None:
        item = project(
            match=match(match_status="identity-uncertain", matched_identifier="generic:the-git/git"),
            decision=decision(evidence_freshness="stale", finding_rule_id="advisory-identity-uncertain"),
        )
        self.assertEqual(item["software"]["product_identity"]["state"], "candidate")
        self.assertIn("PRODUCT_IDENTITY_NOT_REVIEWED", item["unknowns"])
        self.assertIn("EVIDENCE_STALE", item["unknowns"])
        self.assertNotIn("2.49.1", item["remediation"]["action"])

    def test_ranking_is_stable_and_explained(self) -> None:
        def ranked_item(finding_id, band):
            return project(
                decision=decision(finding_id=finding_id, action_band=band),
                finding=finding(finding_id=finding_id),
            )

        items = [
            ranked_item("fnd_" + "c" * 32, "plan"),
            ranked_item("fnd_" + "b" * 32, "act-now"),
            ranked_item("fnd_" + "a" * 32, "act-now"),
        ]
        ranked = rank_exposures(items)
        self.assertEqual(
            [(item["priority_rank"], item["finding_id"]) for item in ranked],
            [(1, "fnd_" + "a" * 32), (2, "fnd_" + "b" * 32), (3, "fnd_" + "c" * 32)],
        )
        self.assertEqual(rank_exposures(list(reversed(items))), ranked)
        self.assertIn("ACTION_BAND_ACT_NOW", ranked[0]["priority_basis"])


class EvaluationPacketTests(unittest.TestCase):
    def test_identical_snapshot_gives_identical_packet(self) -> None:
        first = evaluation_packet(rank_exposures([project()])[0], blinded=False)
        second = evaluation_packet(rank_exposures([project()])[0], blinded=False)
        self.assertEqual(json.dumps(first, sort_keys=True, default=str), json.dumps(second, sort_keys=True, default=str))
        self.assertEqual(first["content_digest"], packet_digest(first))

    def test_packet_excludes_identifiers_and_free_text(self) -> None:
        packet = evaluation_packet(rank_exposures([project()])[0], blinded=False)
        serialized = json.dumps(packet, default=str)
        for sensitive in (
            "site-sensitive-alpha", "host-alice-laptop", "alice-laptop.corp.example", "10.20.30.40",
            "alice@example.com", "The Git Development Community", FINDING, COMPONENT, MATCH,
            OBSERVATION, KEV_RECORD, "exv_", "Review and test upgrade", "pmap-git-for-windows",
            "adv_" + "3" * 32,
        ):
            self.assertNotIn(sensitive, serialized)
        self.assertEqual(packet["subject"], {"site": "site-1", "asset": "asset-1", "finding": "finding-1"})
        self.assertEqual(packet["software"]["observation_evidence"], ["evidence-1"])
        self.assertEqual(packet["software"]["canonical_product"], "git-scm/git")
        self.assertEqual(packet["rubric"], list(PACKET_RUBRIC))
        self.assertEqual(packet["decision"]["action_band"], "act-now")

    def test_blinded_packet_withholds_the_conclusion(self) -> None:
        packet = evaluation_packet(rank_exposures([project()])[0], blinded=True)
        self.assertTrue(packet["blinded"])
        self.assertNotIn("decision", packet)
        serialized = json.dumps(packet, default=str)
        for conclusion in ("act-now", "immediate", "EXPLOITATION_KNOWN", "priority_rank"):
            self.assertNotIn(conclusion, serialized)
        self.assertIn("question", packet)
        self.assertEqual(packet["content_digest"], packet_digest(packet))


if __name__ == "__main__":
    unittest.main()
