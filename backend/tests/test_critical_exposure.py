from __future__ import annotations

import hashlib
import json
import unittest
from datetime import datetime, timedelta, timezone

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
CVE = "CVE-2099-0001"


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
        "evaluated_at": AS_OF - timedelta(hours=1),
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
        "aliases": [CVE, "OAW-SYNTHETIC-2099-0001"],
        "evaluated_at": AS_OF - timedelta(hours=1),
    }
    value.update(updates)
    return value


def asset(**updates):
    value = {
        "asset_id": "host-alice-laptop",
        "hostname": "alice-laptop.corp.example",
        "ip_address": "10.20.30.40",
        "metadata": {"security_coverage": "covered", "owner": "alice@example.com"},
        "platform": "windows",
        "last_seen_at": AS_OF - timedelta(hours=2),
        "updated_at": AS_OF - timedelta(hours=2),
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


KEV_AVAILABLE = {
    "freshness": "fresh",
    "active_catalog": {"catalog_version": "2026.12.01", "catalog_date_released": datetime(2026, 12, 1, tzinfo=timezone.utc)},
    "activated_at": AS_OF - timedelta(days=1),
}
KEV_STALE = {**KEV_AVAILABLE, "freshness": "stale"}
KEV_UNAVAILABLE = {"freshness": "unavailable", "active_catalog": None, "activated_at": None}
LISTED = {CVE: {"kev_record_id": KEV_RECORD, "cve_id": CVE}}
NOT_LISTED = {CVE: None}


def project(**overrides):
    values = {
        "decision": decision(),
        "finding": finding(),
        "match": match(),
        "asset": asset(),
        "service_exposures": [exposure()],
        "kev_catalog": KEV_AVAILABLE,
        "kev_records": LISTED,
        "as_of": AS_OF,
        "declared_criteria": DECLARED,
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

    def test_negative_kev_requires_verified_advisory_linkage(self) -> None:
        quiet = decision(exploitation_status="unknown", action_band="plan", urgency="scheduled")
        not_listed = project(decision=quiet, kev_records=NOT_LISTED)
        active = not_listed["exploitation"]["active"]
        self.assertEqual(active["state"], "not-in-current-kev")
        self.assertEqual(active["checked_aliases"], [CVE])
        self.assertEqual(active["catalog_version"], "2026.12.01")
        self.assertNotIn("ACTIVE_EXPLOITATION_UNKNOWN", not_listed["unknowns"])
        # No CVE alias: the catalog cannot speak about this advisory.
        unlinked = project(decision=quiet, match=match(aliases=["OAW-SYNTHETIC-2099-0001"]), kev_records={})
        self.assertEqual(unlinked["exploitation"]["active"]["state"], "unknown")
        self.assertIn("ADVISORY_KEV_LINKAGE_MISSING", unlinked["unknowns"])
        self.assertIn("ACTIVE_EXPLOITATION_UNKNOWN", unlinked["unknowns"])
        # Membership never looked up: not a negative either.
        unchecked = project(decision=quiet, kev_records={})
        self.assertEqual(unchecked["exploitation"]["active"]["state"], "unknown")
        stale = project(decision=quiet, kev_catalog=KEV_STALE, kev_records=NOT_LISTED)
        self.assertEqual(stale["exploitation"]["active"]["state"], "stale")
        self.assertIn("KEV_CATALOG_STALE", stale["unknowns"])
        self.assertIn("ACTIVE_EXPLOITATION_UNKNOWN", stale["unknowns"])
        unavailable = project(decision=quiet, kev_catalog=KEV_UNAVAILABLE, kev_records=None)
        self.assertEqual(unavailable["exploitation"]["active"]["state"], "unavailable")
        self.assertIn("ACTIVE_EXPLOITATION_UNKNOWN", unavailable["unknowns"])
        for item in (unlinked, unchecked, stale, unavailable):
            self.assertNotEqual(item["exploitation"]["active"]["state"], "not-in-current-kev")

    def test_catalog_rotation_before_reevaluation_is_reported_not_hidden(self) -> None:
        rotated_out = project(kev_records=NOT_LISTED)  # decision still says known-exploited
        self.assertEqual(rotated_out["exploitation"]["active"]["state"], "not-in-current-kev")
        self.assertFalse(rotated_out["exploitation"]["active"]["decision_consistent"])
        self.assertIn("DECISION_REEVALUATION_PENDING", rotated_out["unknowns"])
        rotated_in = project(decision=decision(exploitation_status="unknown"), finding=finding(evidence=finding()["evidence"][:2]))
        self.assertEqual(rotated_in["exploitation"]["active"]["state"], "reported-in-kev")
        self.assertEqual(rotated_in["exploitation"]["active"]["evidence_ids"], [KEV_RECORD])
        self.assertIn("DECISION_REEVALUATION_PENDING", rotated_in["unknowns"])
        consistent = project()
        self.assertTrue(consistent["exploitation"]["active"]["decision_consistent"])
        self.assertNotIn("DECISION_REEVALUATION_PENDING", consistent["unknowns"])

    def test_reported_exploitation_does_not_depend_on_the_applicability_verdict(self) -> None:
        for status in ("affected", "not-affected", "fixed", "identity-uncertain"):
            with self.subTest(status=status):
                item = project(match=match(match_status=status))
                self.assertEqual(item["exploitation"]["active"]["state"], "reported-in-kev")

    def test_each_factor_names_its_governing_time_and_version(self) -> None:
        temporal = project()["temporal"]
        self.assertEqual(temporal["as_of"], AS_OF)
        self.assertEqual(temporal["historical_reconstruction"], "exposure-evidence-only")
        inputs = temporal["inputs"]
        self.assertEqual(inputs["decision"]["recorded_at"], AS_OF - timedelta(hours=1))
        self.assertEqual(inputs["decision"]["version"], "oaw.decision.rules.v2")
        self.assertEqual(inputs["applicability"]["recorded_at"], AS_OF - timedelta(hours=1))
        self.assertEqual(inputs["applicability"]["advisory_revision"], datetime(2026, 12, 1, tzinfo=timezone.utc))
        self.assertEqual(inputs["exploitation"]["recorded_at"], AS_OF - timedelta(days=1))
        self.assertEqual(inputs["exploitation"]["version"], "2026.12.01")
        self.assertEqual(inputs["exposure"]["cutoff"], AS_OF)
        self.assertEqual(inputs["controls"]["recorded_at"], AS_OF - timedelta(hours=2))
        self.assertEqual(temporal["conflicts"], [])

    def test_inputs_newer_than_the_cutoff_are_named_conflicts(self) -> None:
        later = AS_OF + timedelta(minutes=5)
        item = project(
            decision=decision(evaluated_at=later),
            match=match(evaluated_at=later.isoformat()),
            kev_catalog={**KEV_AVAILABLE, "activated_at": later},
        )
        self.assertEqual(item["temporal"]["conflicts"], ["applicability", "decision", "exploitation"])

    def test_partial_service_read_never_supports_a_negative_exposure(self) -> None:
        partial = project(service_exposures=[exposure("not-reachable", "tcp/22")], services_complete=False)
        self.assertEqual(partial["exposure"]["asset_exposure"], "unknown")
        self.assertFalse(partial["exposure"]["services_complete"])
        self.assertIn("ASSET_EXPOSURE_EVIDENCE_PARTIAL", partial["unknowns"])
        internal = project(service_exposures=[exposure("internally-reachable", "tcp/22")], services_complete=False)
        self.assertEqual(internal["exposure"]["asset_exposure"], "unknown")
        internet = project(service_exposures=[exposure("internet-reachable")], services_complete=False)
        self.assertEqual(internet["exposure"]["asset_exposure"], "internet-reachable")
        self.assertIn("ASSET_EXPOSURE_EVIDENCE_PARTIAL", internet["unknowns"])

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


def scalar_values(value):
    if isinstance(value, dict):
        for item in value.values():
            yield from scalar_values(item)
    elif isinstance(value, list):
        for item in value:
            yield from scalar_values(item)
    else:
        yield value


class PacketPrivacyAndBlindingTests(unittest.TestCase):
    def test_identifying_version_annotation_never_leaves_the_product(self) -> None:
        annotated = "2.49.0 (built for alice-laptop.corp.example by alice@example.com)"
        item = rank_exposures([project(match=match(installed_version=annotated))])[0]
        for blinded in (False, True):
            with self.subTest(blinded=blinded):
                packet = evaluation_packet(item, blinded=blinded)
                serialized = json.dumps(packet)
                for sensitive in ("alice", "corp.example", "built for"):
                    self.assertNotIn(sensitive, serialized)
                # The public release stays comparable; the annotation is marked, not silently dropped.
                self.assertEqual(packet["software"]["installed_version"], "2.49.0")
                self.assertEqual(packet["software"]["installed_version_qualifier"], "withheld")
                self.assertIn("software.installed_version", packet["withheld"])
        opaque = evaluation_packet(rank_exposures([project(match=match(installed_version="alice-build"))])[0], blinded=True)
        self.assertIsNone(opaque["software"]["installed_version"])
        self.assertIn("software.installed_version", opaque["withheld"])
        plain = evaluation_packet(rank_exposures([project()])[0], blinded=True)
        self.assertEqual(plain["software"]["installed_version"], "2.49.0")
        self.assertIsNone(plain["software"]["installed_version_qualifier"])
        self.assertEqual(plain["withheld"], [])

    def test_adversarial_nested_values_are_withheld(self) -> None:
        hostile = match(
            ecosystem="generic alice@example.com",
            source_record_id="OAW alice@example.com",
            fixed_version="2.49.1 for alice-laptop",
            affected_range=">=2.0.0; alice-laptop.corp.example",
            cvss="9.1 alice",
            advisory_checksum="alice",
        )
        item = rank_exposures([project(match=hostile, service_exposures=[exposure(service="tcp/443 alice")])])[0]
        for blinded in (False, True):
            packet = evaluation_packet(item, blinded=blinded)
            self.assertNotIn("alice", json.dumps(packet))
            # Match-recorded ranges and fixed versions are not exported at all;
            # declared criteria are checked in PacketVersionCriteriaTests.
            self.assertNotIn("affected_range", packet["applicability"])
            self.assertNotIn("fixed_version", packet["applicability"])
            for path in (
                "software.ecosystem", "applicability.advisory_record",
                "applicability.advisory_checksum", "severity.cvss", "exposure.services.service",
            ):
                self.assertIn(path, packet["withheld"])
            self.assertIn("PACKET_VALUE_WITHHELD", packet["unknowns"])

    def test_blinded_packet_withholds_every_conclusion_including_indirect_codes(self) -> None:
        cases = (
            ("affected", {}),
            ("identity-uncertain", {"matched_identifier": "generic:the-git/git"}),
            ("version-unknown", {"installed_version": None}),
        )
        verdicts = {
            "affected", "not-affected", "fixed", "identity-uncertain", "version-unknown",
            "act-now", "immediate", "advisory-fixed-version", "applicability-not-established",
        }
        for status, extra in cases:
            with self.subTest(status=status):
                # NOT_LISTED with a known-exploited decision also raises the reevaluation code.
                item = rank_exposures([project(match=match(match_status=status, **extra), kev_records=NOT_LISTED)])[0]
                packet = evaluation_packet(item, blinded=True)
                self.assertNotIn("decision", packet)
                self.assertNotIn("status", packet["applicability"])
                self.assertFalse(verdicts & {value for value in scalar_values(packet) if isinstance(value, str)})
                for code in ("VERSION_APPLICABILITY_NOT_ESTABLISHED", "DECISION_REEVALUATION_PENDING"):
                    self.assertNotIn(code, packet["unknowns"])
                unblinded = evaluation_packet(item, blinded=False)
                self.assertEqual(unblinded["applicability"]["status"], status)

    def test_digest_is_computed_from_the_delivered_json(self) -> None:
        for blinded in (False, True):
            packet = evaluation_packet(rank_exposures([project()])[0], blinded=blinded)
            delivered = json.loads(json.dumps(packet))
            self.assertEqual(delivered, packet)
            content = {key: value for key, value in delivered.items() if key != "content_digest"}
            expected = hashlib.sha256(
                json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
            ).hexdigest()
            self.assertEqual(packet["content_digest"], expected)


class AdvisorIsolationTests(unittest.TestCase):
    def test_importance_never_reaches_advisor_context_or_answer(self) -> None:
        from app.ai_advisor import ReadOnlyHubTools, _critical_exposure_answer, build_tool_context

        for importance in ("high", "unknown"):
            with self.subTest(importance=importance):
                code = f"ASSET_IMPORTANCE_{importance.upper()}"
                item = rank_exposures([
                    project(decision=decision(
                        asset_importance=importance,
                        reason_codes=["VULNERABILITY_CONFIRMED", "EXPLOITATION_KNOWN", code],
                    ))
                ])[0]
                self.assertIn(code, item["priority_basis"])  # the server-side item keeps its full basis
                tools = ReadOnlyHubTools(
                    sites=[{"site_id": "site-sensitive-alpha", "name": "Alpha", "description": "Alpha"}],
                    sensors=[], assets=[], critical_exposures=[item], now=AS_OF,
                )
                context, _, _ = build_tool_context(
                    tools, question="Why is this urgent?", site_id="site-sensitive-alpha", asset_id=None,
                    finding_id=FINDING,
                )
                view = context["critical_exposure"]
                serialized = json.dumps({"stored": tools.critical_exposures, "context": view}, default=str).lower()
                self.assertNotIn("importance", serialized)
                self.assertNotIn("priority_rank", serialized)
                answer, action = _critical_exposure_answer(view)
                self.assertNotIn("importance", (answer + action).lower())
                # Authoritative band and citations survive.
                self.assertEqual(view["decision"]["action_band"], "act-now")
                self.assertEqual(view["applicability"]["match_id"], MATCH)
                self.assertIn("act-now", answer)

    def test_real_critical_asset_rule_identifier_never_reaches_the_advisor(self) -> None:
        from dataclasses import asdict

        from app.ai_advisor import ReadOnlyHubTools, _critical_exposure_answer, build_tool_context
        from app.decisions import DECISION_RULESET_V2, DecisionEvidence, DecisionInput, evaluate_decision_with_ruleset

        evaluated = evaluate_decision_with_ruleset(
            DecisionInput(
                finding_id=FINDING, site_id="site-sensitive-alpha", rule_id="vulnerable-component",
                subject_type="asset", category="vulnerability", severity="high", confidence=0.95,
                evidence_freshness="fresh", status="active", finding_evaluated_at=AS_OF - timedelta(hours=1),
                asset_importance="critical",
                evidence=(
                    DecisionEvidence(MATCH, "vulnerability-match", "fresh"),
                    DecisionEvidence(KEV_RECORD, "kev-prioritization", "fresh"),
                ),
            ),
            DECISION_RULESET_V2,
        )
        self.assertEqual(evaluated.decision_rule_id, "vulnerability-known-exploited-critical-asset")
        record = {key: value for key, value in asdict(evaluated).items() if value is not None}
        record["evaluated_at"] = AS_OF - timedelta(hours=1)
        item = rank_exposures([project(decision=decision(**record))])[0]
        self.assertEqual(item["decision"]["decision_rule_id"], "vulnerability-known-exploited-critical-asset")
        from app.ai_advisor import AdvisorQueryRequest, DeterministicDemoProvider, run_advisor

        tools = ReadOnlyHubTools(
            now=AS_OF,
            sites=[{"site_id": "site-sensitive-alpha", "name": "Alpha"}], sensors=[],
            assets=[{"asset_id": "host-alice-laptop", "site_id": "site-sensitive-alpha", "observed_at": AS_OF,
                     "confidence": 0.9}],
            findings=[{"finding_id": FINDING, "site_id": "site-sensitive-alpha", "asset_id": "host-alice-laptop",
                       "sensor_id": None, "rule_id": "vulnerable-component", "category": "vulnerability",
                       "match_ids": [], "title": "Vulnerable component", "severity": "high", "confidence": 0.95,
                       "status": "active", "evidence_observed_at": AS_OF, "evidence_freshness": "fresh"}],
            asset_risks=[], site_risks=[], critical_exposures=[item],
        )
        question = "Why is this urgent?"
        context, _, _ = build_tool_context(
            tools, question=question, site_id="site-sensitive-alpha", asset_id=None, finding_id=FINDING,
        )
        view = context["critical_exposure"]
        answer, action = _critical_exposure_answer(view)
        response = run_advisor(
            request=AdvisorQueryRequest(question=question, site_id="site-sensitive-alpha", finding_id=FINDING),
            tools=tools, provider=DeterministicDemoProvider(),
        )
        serialized = json.dumps(
            {"stored": tools.critical_exposures, "context": context, "answer": answer, "action": action,
             "response": response.model_dump(mode="json")},
            default=str,
        ).lower()
        for protected in ("critical-asset", "critical_asset", "importance", "restricted", "decision_rule_id"):
            self.assertNotIn(protected, serialized)
        # No rule identifier, sentinel or decision reason code is present for any rule.
        self.assertEqual(set(view["decision"]), {"action_band", "urgency", "ruleset_version", "finding_rule_id"})
        # The authoritative band stays, and the selected finding is cited first.
        self.assertEqual(view["decision"]["action_band"], "act-now")
        self.assertIn("act-now", response.answer)
        self.assertEqual(response.evidence[0].evidence_id, f"finding:{FINDING}")


DECLARED = {
    "state": "declared",
    "exact_versions": [],
    "fixed_versions": ["2.49.1"],
    "ranges": [{"introduced": "2.0.0", "introduced_inclusive": True, "fixed": "2.49.1", "fixed_inclusive": False}],
}


def present_paths(value, prefix=""):
    """Every path that carries a value, so field presence can be compared."""

    if isinstance(value, dict):
        for key, item in value.items():
            yield from present_paths(item, f"{prefix}.{key}" if prefix else key)
    elif isinstance(value, list):
        if value:
            yield prefix
    elif value is not None:
        yield prefix


class PacketVersionCriteriaTests(unittest.TestCase):
    """Packet version criteria come from the declared advisory, never from the match outcome."""

    OUTCOMES = {
        "affected": {"installed_version": "2.49.0"},
        "fixed": {"installed_version": "2.49.1", "affected_range": None,
                  "reason_codes": ["reviewed-product-mapping-match", "installed-version-fixed"]},
        "identity-uncertain": {"installed_version": "2.49.0", "affected_range": None,
                               "reason_codes": ["reviewed-product-mapping-not-current"]},
    }

    def packet(self, status, *, blinded, declared=DECLARED, **extra):
        values = {**self.OUTCOMES[status], **extra}
        item = rank_exposures([project(match=match(match_status=status, **values), declared_criteria=declared)])[0]
        return evaluation_packet(item, blinded=blinded)

    def test_blinded_field_presence_does_not_depend_on_the_outcome(self) -> None:
        packets = {status: self.packet(status, blinded=True) for status in self.OUTCOMES}
        presence = {status: set(present_paths(packet)) for status, packet in packets.items()}
        self.assertEqual(presence["affected"], presence["fixed"])
        self.assertEqual(presence["affected"], presence["identity-uncertain"])
        for status, packet in packets.items():
            with self.subTest(status=status):
                criteria = packet["applicability"]["version_criteria"]
                self.assertEqual(criteria["fixed_versions"], ["2.49.1"])
                self.assertEqual(criteria["ranges"], [">=2.0.0, <2.49.1"])
                self.assertNotIn("affected_range", packet["applicability"])
                self.assertNotIn("fixed_version", packet["applicability"])
                self.assertEqual(packet["software"]["identity_state"], "reviewed")
                self.assertNotIn("PRODUCT_IDENTITY_NOT_REVIEWED", packet["unknowns"])
                content = {key: value for key, value in packet.items() if key != "content_digest"}
                self.assertEqual(
                    packet["content_digest"],
                    hashlib.sha256(
                        json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
                    ).hexdigest(),
                )
        # Unblinded packets still state the verdict and keep the same declared criteria.
        for status in self.OUTCOMES:
            unblinded = self.packet(status, blinded=False)
            self.assertEqual(unblinded["applicability"]["status"], status)
            self.assertEqual(
                unblinded["applicability"]["version_criteria"], packets[status]["applicability"]["version_criteria"]
            )

    def test_private_numeric_annotation_beyond_declared_precision_is_withheld(self) -> None:
        for blinded in (False, True):
            with self.subTest(blinded=blinded):
                packet = self.packet("affected", blinded=blinded, installed_version="2.49.0.4711")
                self.assertNotIn("4711", json.dumps(packet))
                self.assertEqual(packet["software"]["installed_version"], "2.49.0")
                self.assertEqual(packet["software"]["installed_version_qualifier"], "withheld")
                self.assertIn("software.installed_version", packet["withheld"])

    def test_without_declared_public_versions_installed_version_stays_uncertain(self) -> None:
        unavailable = {"state": "unavailable", "exact_versions": [], "fixed_versions": [], "ranges": []}
        for declared in (None, unavailable):
            for blinded in (False, True):
                with self.subTest(declared=declared, blinded=blinded):
                    packet = self.packet("affected", blinded=blinded, declared=declared)
                    self.assertIsNone(packet["software"]["installed_version"])
                    self.assertEqual(packet["software"]["installed_version_qualifier"], "withheld")
                    self.assertEqual(packet["applicability"]["version_criteria"]["state"], "unavailable")
                    self.assertIn("ADVISORY_VERSION_CRITERIA_UNAVAILABLE", packet["unknowns"])
                    self.assertIn("PACKET_VALUE_WITHHELD", packet["unknowns"])

    def test_hostile_declared_criteria_are_withheld(self) -> None:
        hostile = {
            "state": "declared",
            "exact_versions": ["2.49.0 alice"],
            "fixed_versions": ["2.49.1-alice@example.com"],
            "ranges": [{"introduced": "2.0.0; alice-laptop", "fixed": "2.49.1"}],
        }
        packet = self.packet("affected", blinded=True, declared=hostile)
        self.assertNotIn("alice", json.dumps(packet))
        for path in (
            "applicability.version_criteria.exact_versions",
            "applicability.version_criteria.fixed_versions",
            "applicability.version_criteria.ranges",
        ):
            self.assertIn(path, packet["withheld"])


class KevAliasCoverageTests(unittest.TestCase):
    def aliases(self, count):
        return [f"CVE-2099-{number:05d}" for number in range(1, count + 1)]

    def test_listing_under_alias_17_of_32_is_found(self) -> None:
        aliases = self.aliases(32)
        listed = aliases[16]
        records = {alias: None for alias in aliases}
        records[listed] = {"kev_record_id": KEV_RECORD, "cve_id": listed}
        item = project(match=match(aliases=aliases), kev_records=records)
        active = item["exploitation"]["active"]
        self.assertEqual(active["state"], "reported-in-kev")
        self.assertEqual(active["checked_aliases"], aliases)

    def test_every_permitted_alias_must_be_checked_before_a_negative(self) -> None:
        aliases = self.aliases(32)
        partial = {alias: None for alias in aliases[:31]}
        self.assertEqual(
            project(match=match(aliases=aliases), kev_records=partial)["exploitation"]["active"]["state"], "unknown"
        )
        complete = {alias: None for alias in aliases}
        self.assertEqual(
            project(match=match(aliases=aliases), kev_records=complete)["exploitation"]["active"]["state"],
            "not-in-current-kev",
        )

    def test_aliases_beyond_the_permitted_limit_prevent_a_negative(self) -> None:
        aliases = self.aliases(33)
        item = project(match=match(aliases=aliases), kev_records={alias: None for alias in aliases})
        self.assertEqual(item["exploitation"]["active"]["state"], "unknown")
        self.assertIn("ADVISORY_ALIAS_LIMIT_EXCEEDED", item["unknowns"])


if __name__ == "__main__":
    unittest.main()


def affected_row(affected_id, **updates):
    value = {
        "advisory_id": "adv_" + "3" * 32, "affected_id": affected_id, "ecosystem": "generic",
        "vendor": "git-scm", "name": "git", "normalized_name": "git", "canonical_identifier": None,
        "architectures": [], "platforms": ["windows"], "exact_versions": [], "fixed_versions": ["2.49.1"],
        "ranges": [{"introduced": "2.0.0", "introduced_inclusive": True, "fixed": "2.49.1", "fixed_inclusive": False}],
    }
    value.update(updates)
    return value


MULTI_ROW_ADVISORY = [
    affected_row("aff_windows"),
    affected_row("aff_linux", platforms=["linux"], fixed_versions=["2.48.9"],
                 ranges=[{"introduced": "2.0.0", "introduced_inclusive": True, "fixed": "2.48.9"}]),
    affected_row("aff_helper", vendor="other-vendor", normalized_name="git-helper", platforms=[],
                 fixed_versions=["9.9.9"], ranges=[{"introduced": "1.0.0", "fixed": "9.9.9"}]),
]


class DeclaredCriteriaSelectionTests(unittest.TestCase):
    """The affected entry is chosen by identity and platform, never by the match outcome."""

    OUTCOMES = {
        "affected": {"installed_version": "2.49.0"},
        "fixed": {"installed_version": "2.49.1", "affected_range": None, "fixed_version": None,
                  "reason_codes": ["reviewed-product-mapping-match", "installed-version-fixed"]},
        "version-unknown": {"installed_version": None, "affected_range": None, "fixed_version": None,
                            "reason_codes": ["reviewed-product-mapping-match", "installed-version-missing"]},
    }

    def select(self, rows=MULTI_ROW_ADVISORY, platform="windows", **updates):
        from app.critical_exposure import select_declared_criteria

        return select_declared_criteria(match(**updates), rows, asset_platform=platform)

    def test_blinded_packets_agree_across_outcomes_and_winning_entries(self) -> None:
        packets = {}
        for status, values in self.OUTCOMES.items():
            for winner in ("aff_windows", "aff_linux", "aff_helper"):
                selected = self.select(match_status=status, affected_id=winner, **values)
                self.assertEqual(selected["state"], "declared")
                self.assertEqual(selected["affected_id"], "aff_windows")
                item = rank_exposures([project(match=match(match_status=status, affected_id=winner, **values),
                                               declared_criteria=selected)])[0]
                packets[(status, winner)] = evaluation_packet(item, blinded=True)
        criteria = {key: packet["applicability"]["version_criteria"] for key, packet in packets.items()}
        self.assertEqual(len({json.dumps(value, sort_keys=True) for value in criteria.values()}), 1)
        self.assertEqual(next(iter(criteria.values()))["fixed_versions"], ["2.49.1"])
        # Field presence may differ only where the installed version itself is absent.
        presence = {key: set(present_paths(packet)) - {"software.installed_version"} for key, packet in packets.items()}
        self.assertEqual(len({frozenset(value) for value in presence.values()}), 1)

    def test_identity_paths_select_the_same_entry(self) -> None:
        cases = {
            "reviewed product": {},
            "observed name and vendor": {"matched_identifier": None, "normalized_name": "git", "vendor": "git-scm"},
        }
        for name, updates in cases.items():
            with self.subTest(case=name):
                self.assertEqual(self.select(**updates)["affected_id"], "aff_windows")
        rows = [affected_row("aff_purl", canonical_identifier="pkg:generic/git-scm/git", platforms=[]),
                affected_row("aff_other_purl", canonical_identifier="pkg:generic/other/git", platforms=[])]
        selected = self.select(rows=rows, matched_identifier="pkg:generic/git-scm/git@2.49.0")
        self.assertEqual(selected["affected_id"], "aff_purl")

    def test_ambiguous_or_undeterminable_selection_is_withheld(self) -> None:
        duplicate = [*MULTI_ROW_ADVISORY, affected_row("aff_windows_again", fixed_versions=["2.49.2"])]
        self.assertEqual(self.select(rows=duplicate)["state"], "ambiguous")
        # Without a known asset platform the platform-specific entries cannot be told apart.
        self.assertEqual(self.select(platform=None)["state"], "ambiguous")
        # An architecture constraint the match cannot establish is not guessed.
        constrained = [affected_row("aff_windows", architectures=["arm64"])]
        self.assertEqual(self.select(rows=constrained, architecture=None)["state"], "ambiguous")
        self.assertEqual(self.select(rows=constrained, architecture="amd64")["state"], "unavailable")
        self.assertEqual(self.select(rows=constrained, architecture="arm64")["state"], "declared")
        self.assertEqual(self.select(ecosystem="npm")["state"], "unavailable")
        for blinded in (False, True):
            with self.subTest(blinded=blinded):
                item = rank_exposures([project(declared_criteria=self.select(rows=duplicate))])[0]
                packet = evaluation_packet(item, blinded=blinded)
                criteria = packet["applicability"]["version_criteria"]
                self.assertEqual(criteria["state"], "ambiguous")
                self.assertEqual((criteria["exact_versions"], criteria["fixed_versions"], criteria["ranges"]),
                                 ([], [], []))
                self.assertNotIn("2.49.2", json.dumps(packet))
                self.assertIn("ADVISORY_CRITERIA_SELECTION_AMBIGUOUS", packet["unknowns"])
                self.assertIsNone(packet["software"]["installed_version"])


class CatalogMaximumCriteriaTests(unittest.TestCase):
    """Every value the catalog accepts reaches the packet; anything beyond it is marked incomplete."""

    def maximal(self, **updates):
        value = {
            "state": "declared",
            "exact_versions": [f"3.0.{index}" for index in range(256)],
            "fixed_versions": [f"4.{index}.0" for index in range(32)],
            "ranges": [{"introduced": f"5.{index}.0", "introduced_inclusive": True, "fixed": f"5.{index}.9"}
                       for index in range(32)],
        }
        value.update(updates)
        return value

    def test_positive_only_at_exact_entry_33_is_exported(self) -> None:
        for blinded in (False, True):
            with self.subTest(blinded=blinded):
                item = rank_exposures([project(match=match(installed_version="3.0.32"),
                                               declared_criteria=self.maximal())])[0]
                packet = evaluation_packet(item, blinded=blinded)
                criteria = packet["applicability"]["version_criteria"]
                self.assertEqual(len(criteria["exact_versions"]), 256)
                self.assertEqual(criteria["exact_versions"].index("3.0.32"), 32)
                self.assertEqual(len(criteria["fixed_versions"]), 32)
                self.assertEqual(len(criteria["ranges"]), 32)
                self.assertTrue(criteria["complete"])
                self.assertEqual(packet["software"]["installed_version"], "3.0.32")
                self.assertIsNone(packet["software"]["installed_version_qualifier"])
                self.assertNotIn("ADVISORY_CRITERIA_INCOMPLETE", packet["unknowns"])
                content = {key: value for key, value in packet.items() if key != "content_digest"}
                self.assertEqual(
                    packet["content_digest"],
                    hashlib.sha256(
                        json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
                    ).hexdigest(),
                )

    def test_private_annotation_is_withheld_at_maximum_coverage(self) -> None:
        item = rank_exposures([project(match=match(installed_version="3.0.32.4711"),
                                       declared_criteria=self.maximal())])[0]
        packet = evaluation_packet(item, blinded=True)
        self.assertNotIn("4711", json.dumps(packet))
        self.assertEqual(packet["software"]["installed_version"], "3.0.32")
        self.assertEqual(packet["software"]["installed_version_qualifier"], "withheld")

    def test_values_beyond_the_catalog_maximum_are_marked_incomplete(self) -> None:
        oversized = self.maximal(exact_versions=[f"3.0.{index}" for index in range(257)])
        item = rank_exposures([project(declared_criteria=oversized)])[0]
        self.assertFalse(item["applicability"]["declared_criteria"]["complete"])
        self.assertIn("ADVISORY_CRITERIA_INCOMPLETE", item["unknowns"])
        packet = evaluation_packet(item, blinded=True)
        self.assertFalse(packet["applicability"]["version_criteria"]["complete"])
        self.assertEqual(len(packet["applicability"]["version_criteria"]["exact_versions"]), 256)
        self.assertIn("ADVISORY_CRITERIA_INCOMPLETE", packet["unknowns"])


class ControlsReceiptTimeTests(unittest.TestCase):
    def test_controls_are_recorded_when_the_server_received_them(self) -> None:
        late = asset(last_seen_at=AS_OF - timedelta(hours=2), updated_at=AS_OF + timedelta(minutes=5))
        temporal = project(asset=late)["temporal"]
        self.assertIn("controls", temporal["conflicts"])
        self.assertEqual(temporal["inputs"]["controls"]["received_at"], AS_OF + timedelta(minutes=5))
        missing = project(asset=asset(updated_at=None))["temporal"]
        self.assertIn("controls", missing["unverifiable"])
        self.assertEqual(project()["temporal"]["conflicts"], [])
        self.assertEqual(project()["temporal"]["unverifiable"], [])
