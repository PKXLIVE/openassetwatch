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


def verified(value):
    """Advisory evidence verified for the revision the match evaluated (the match's own fixture values)."""

    value = value or {}
    return {
        "state": "verified",
        "checksum": value.get("advisory_checksum"),
        "aliases": list(value.get("aliases") or []),
        "cvss": value.get("cvss"),
        "severity": value.get("severity"),
        "modified_at": value.get("modified_at"),
    }


def basis(**updates):
    """The component identity basis recorded with an evaluation."""

    value = {
        "ecosystem": "generic",
        "canonical_identifier": None,
        "normalized_name": "git",
        "vendor": "the git development community",
        "architecture": "amd64",
        "asset_platform": "windows",
        "mapping": {
            "state": "reviewed",
            "reviewed_product": {"vendor": "git-scm", "product": "git", "mapping_ref": "pmap-git-for-windows@r1"},
            "candidate_products": [],
            "catalog_version": "controlled-r1",
        },
    }
    value.update(updates)
    return value


UNMAPPED = {"state": "unmapped", "reviewed_product": None, "candidate_products": [], "catalog_version": None}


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
        "identity_basis": basis(),
    }
    values.update(overrides)
    values.setdefault("advisory_evidence", verified(values["match"]))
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
    """The affected entry is chosen by the recorded identity basis and platform, never by the match outcome."""

    OUTCOMES = {
        "affected": {"installed_version": "2.49.0"},
        "fixed": {"installed_version": "2.49.1", "affected_range": None, "fixed_version": None,
                  "reason_codes": ["reviewed-product-mapping-match", "installed-version-fixed"]},
        "version-unknown": {"installed_version": None, "affected_range": None, "fixed_version": None,
                            "reason_codes": ["reviewed-product-mapping-match", "installed-version-missing"]},
    }

    def select(self, rows=MULTI_ROW_ADVISORY, **updates):
        from app.critical_exposure import select_declared_criteria

        return select_declared_criteria(basis(**updates), rows)

    def test_blinded_packets_agree_across_outcomes_and_winning_entries(self) -> None:
        packets = {}
        for status, values in self.OUTCOMES.items():
            for winner in ("aff_windows", "aff_linux", "aff_helper"):
                selected = self.select()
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
        self.assertEqual(self.select()["affected_id"], "aff_windows")
        # Without a mapping the observed name and vendor name the same entry, as an uncertain identity.
        unmapped = self.select(vendor="git-scm", mapping=UNMAPPED)
        self.assertEqual((unmapped["state"], unmapped["affected_id"]), ("declared", "aff_windows"))
        rows = [affected_row("aff_purl", canonical_identifier="pkg:generic/git-scm/git", platforms=[]),
                affected_row("aff_other_purl", canonical_identifier="pkg:generic/other/git", platforms=[])]
        selected = self.select(rows=rows, canonical_identifier="pkg:generic/git-scm/git", mapping=UNMAPPED)
        self.assertEqual(selected["affected_id"], "aff_purl")

    def test_ambiguous_or_undeterminable_selection_is_withheld(self) -> None:
        duplicate = [*MULTI_ROW_ADVISORY, affected_row("aff_windows_again", fixed_versions=["2.49.2"])]
        self.assertEqual(self.select(rows=duplicate)["state"], "ambiguous")
        # Without a known asset platform the platform-specific entries cannot be told apart.
        self.assertEqual(self.select(asset_platform=None)["state"], "ambiguous")
        # An architecture constraint the evaluation could not establish is not guessed.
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

    def test_a_definite_exclusion_is_not_made_ambiguous_by_an_unknown_constraint(self) -> None:
        rows = [affected_row("aff_windows"),
                affected_row("aff_linux_arm", platforms=["linux"], architectures=["arm64"], fixed_versions=["2.48.9"])]
        # The platform excludes the Linux entry; its unknown architecture cannot bring it back.
        selected = self.select(rows=rows, architecture=None)
        self.assertEqual((selected["state"], selected["affected_id"]), ("declared", "aff_windows"))
        # The same holds when the excluding constraint is the architecture.
        rows = [affected_row("aff_windows", architectures=["amd64"]),
                affected_row("aff_arm", architectures=["arm64"], platforms=["linux"], fixed_versions=["2.48.9"])]
        selected = self.select(rows=rows, asset_platform=None)
        self.assertEqual((selected["state"], selected.get("affected_id")), ("ambiguous", None))
        selected = self.select(rows=rows[1:], asset_platform=None)
        self.assertEqual(selected["state"], "unavailable")

    def test_no_basis_gives_no_criteria(self) -> None:
        from app.critical_exposure import select_declared_criteria

        self.assertEqual(select_declared_criteria(None, MULTI_ROW_ADVISORY)["state"], "unavailable")


PACKAGE = "pkg:deb/oaw-fixture-lib"
PACKAGE_ADVISORY = [
    affected_row("aff_package", ecosystem="deb", vendor=None, name="oaw-fixture-lib", normalized_name="oaw-fixture-lib",
                 canonical_identifier=PACKAGE, platforms=[], exact_versions=["1.4.2"], fixed_versions=[], ranges=[]),
    affected_row("aff_name_only", ecosystem="deb", vendor=None, name="oaw-fixture-lib",
                 normalized_name="oaw-fixture-lib", platforms=[], fixed_versions=["3.0.0"],
                 ranges=[{"introduced": "1.0.0", "introduced_inclusive": True, "fixed": "3.0.0"}]),
]


class IdentityBasisPacketTests(unittest.TestCase):
    """Blinded identity and criteria follow the recorded identity basis, never the entry the outcome chose."""

    def package_basis(self, **updates):
        return basis(ecosystem="deb", canonical_identifier=PACKAGE, normalized_name="oaw-fixture-lib", vendor=None,
                     asset_platform="linux", mapping=UNMAPPED, **updates)

    def packets(self, identity, rows, outcomes):
        from app.critical_exposure import select_declared_criteria

        selected = select_declared_criteria(identity, rows)
        result = {}
        for name, values in outcomes.items():
            item = rank_exposures([project(match=match(ecosystem=identity["ecosystem"], **values),
                                           identity_basis=identity, declared_criteria=selected)])[0]
            result[name] = evaluation_packet(item, blinded=True)
        return selected, result

    def assert_only_version_differs(self, first, second):
        flat = [{path: value for path, value in scalar_paths(packet)} for packet in (first, second)]
        self.assertEqual(set(flat[0]), set(flat[1]))
        changed = {path for path in flat[0] if flat[0][path] != flat[1][path]}
        self.assertLessEqual(changed, {"software.installed_version", "content_digest"})

    def test_package_and_name_only_entries_give_one_evidence_set(self) -> None:
        outcomes = {
            "affected-package": {"match_status": "affected", "matched_identifier": PACKAGE,
                                 "affected_id": "aff_package", "installed_version": "1.4.2",
                                 "affected_range": "exact version list", "fixed_version": None},
            "uncertain-name": {"match_status": "identity-uncertain", "matched_identifier": "deb:/oaw-fixture-lib",
                               "affected_id": "aff_name_only", "installed_version": "1.4.3",
                               "affected_range": None, "fixed_version": "3.0.0",
                               "reason_codes": ["component-identity-lacks-reviewed-canonical-identifier"]},
        }
        selected, packets = self.packets(self.package_basis(), PACKAGE_ADVISORY, outcomes)
        self.assertEqual((selected["state"], selected["affected_id"], selected["uncertain_entries"]),
                         ("declared", "aff_package", True))
        self.assert_only_version_differs(packets["affected-package"], packets["uncertain-name"])
        for packet in packets.values():
            self.assertEqual(packet["software"]["identity_state"], "package-identifier")
            self.assertEqual(packet["applicability"]["version_criteria"]["exact_versions"], ["1.4.2"])
            self.assertIn("ADVISORY_ENTRY_IDENTITY_UNCERTAIN", packet["unknowns"])
            self.assertNotIn("3.0.0", json.dumps(packet))

    def test_unresolved_identity_is_withheld_alike_for_every_outcome(self) -> None:
        outcomes = {
            "uncertain": {"match_status": "identity-uncertain", "matched_identifier": "generic:git-scm/git",
                          "installed_version": "2.49.0"},
            "affected-from-an-earlier-mapping": {"match_status": "affected", "installed_version": "2.49.0"},
        }
        for mapping in (
            {"state": "withdrawn", "reviewed_product": None, "candidate_products": [["git-scm", "git"]],
             "catalog_version": "controlled-r2"},
            {**UNMAPPED},
        ):
            with self.subTest(mapping=mapping["state"]):
                identity = basis(mapping=mapping, vendor="git-scm" if mapping["state"] == "unmapped" else None)
                _, packets = self.packets(identity, MULTI_ROW_ADVISORY, outcomes)
                self.assert_only_version_differs(packets["uncertain"], packets["affected-from-an-earlier-mapping"])
                for packet in packets.values():
                    self.assertEqual(packet["software"]["identity_state"], "candidate")
                    self.assertIsNone(packet["software"]["canonical_product"])
                    self.assertIn("PRODUCT_IDENTITY_NOT_REVIEWED", packet["unknowns"])
                    self.assertNotIn("git-scm", json.dumps(packet))

    def test_conflicting_mappings_name_no_single_entry(self) -> None:
        rows = [affected_row("aff_git"), affected_row("aff_other", vendor="other-vendor", normalized_name="git",
                                                      fixed_versions=["2.47.0"])]
        conflicted = basis(vendor=None, mapping={"state": "conflicted", "reviewed_product": None,
                                                 "candidate_products": [["git-scm", "git"], ["other-vendor", "git"]],
                                                 "catalog_version": "controlled-r4"})
        from app.critical_exposure import select_declared_criteria

        self.assertEqual(select_declared_criteria(conflicted, rows)["state"], "ambiguous")

    def test_unresolved_identity_names_no_product_anywhere(self) -> None:
        from app.critical_exposure import basis_identity

        unresolved = {
            "withdrawn": basis(vendor=None, mapping={"state": "withdrawn", "reviewed_product": None,
                                                     "candidate_products": [["git-scm", "git"]],
                                                     "catalog_version": "controlled-r2"}),
            "unmapped": basis(vendor="git-scm", mapping=UNMAPPED),
            "conflicted": basis(vendor=None, mapping={"state": "conflicted", "reviewed_product": None,
                                                      "candidate_products": [["git-scm", "git"],
                                                                             ["other-vendor", "git"]],
                                                      "catalog_version": "controlled-r4"}),
        }
        expected = {"state": "candidate", "vendor": None, "product": None, "mapping_ref": None}
        for name, identity in unresolved.items():
            with self.subTest(case=name):
                self.assertEqual(basis_identity(identity), expected)
                # The server-side item (detail views, Advisor) names no product either.
                item = project(identity_basis=identity, declared_criteria={"state": "unavailable"})
                self.assertEqual(item["software"]["observed_identity"], expected)
                self.assertNotIn("git-scm", json.dumps(item["software"]["observed_identity"]))

    def test_without_a_recorded_basis_the_identity_is_unavailable(self) -> None:
        item = project(identity_basis=None, declared_criteria={"state": "unavailable"})
        packet = evaluation_packet(rank_exposures([item])[0], blinded=True)
        self.assertEqual(packet["software"]["identity_state"], "candidate")
        self.assertIn("COMPONENT_IDENTITY_BASIS_UNAVAILABLE", packet["unknowns"])


def scalar_paths(value, prefix=""):
    if isinstance(value, dict):
        for key, item in value.items():
            yield from scalar_paths(item, f"{prefix}.{key}" if prefix else key)
    else:
        yield prefix, json.dumps(value, sort_keys=True)


class AdvisoryEvidenceBindingTests(unittest.TestCase):
    """Advisory-derived evidence is used only for the revision the stored match evaluated."""

    def evaluated(self, **updates):
        value = match(evaluated_advisory_checksum="c" * 64, evaluated_status="affected",
                      evaluated_version="2.49.0", evaluation_recorded_at=AS_OF - timedelta(hours=1),
                      component_identity=basis())
        value.update(updates)
        return value

    def rows(self, checksum="c" * 64, **updates):
        return [affected_row("aff_windows", checksum=checksum, aliases=[CVE], cvss=9.1,
                             modified_at=datetime(2026, 12, 1, tzinfo=timezone.utc), **updates)]

    def bind(self, value, rows):
        from app.critical_exposure import bind_advisory_evidence

        return bind_advisory_evidence(value, rows)

    def test_the_evaluated_revision_is_verified(self) -> None:
        evidence = self.bind(self.evaluated(), self.rows())
        self.assertEqual(evidence["state"], "verified")
        self.assertEqual((evidence["checksum"], evidence["aliases"], evidence["cvss"]), ("c" * 64, [CVE], 9.1))
        self.assertEqual([row["affected_id"] for row in evidence["rows"]], ["aff_windows"])

    def test_a_replacement_before_reevaluation_is_pending(self) -> None:
        evidence = self.bind(self.evaluated(), self.rows(checksum="e" * 64, fixed_versions=["2.50.3"]))
        self.assertEqual(evidence["state"], "pending-reevaluation")
        self.assertEqual(evidence["checksum"], "c" * 64)
        self.assertEqual((evidence["rows"], evidence["aliases"], evidence["cvss"], evidence["modified_at"]),
                         ([], [], None, None))

    def test_a_withdrawal_after_the_evaluation_is_pending(self) -> None:
        self.assertEqual(self.bind(self.evaluated(), self.rows(current=False))["state"], "pending-reevaluation")
        withdrawn = self.evaluated(match_status="advisory-withdrawn", evaluated_status="advisory-withdrawn")
        self.assertEqual(self.bind(withdrawn, self.rows(current=False))["state"], "verified")

    def test_missing_or_incoherent_evaluation_records_are_unavailable(self) -> None:
        cases = {
            "no record": {"evaluated_advisory_checksum": None},
            "status disagrees": {"evaluated_status": "not-affected"},
            "version disagrees": {"evaluated_version": "2.48.0"},
            "recorded after the match": {"evaluation_recorded_at": AS_OF},
            "no identity basis": {"component_identity": None},
        }
        for name, updates in cases.items():
            with self.subTest(case=name):
                evidence = self.bind(self.evaluated(**updates), self.rows())
                self.assertEqual(evidence["state"], "unavailable")
                self.assertEqual((evidence["rows"], evidence["aliases"]), ([], []))
        self.assertEqual(self.bind(self.evaluated(), [])["state"], "unavailable")
        self.assertEqual(self.bind(None, self.rows())["state"], "unavailable")

    def test_pending_evidence_cites_nothing_from_the_current_revision(self) -> None:
        pending = {"state": "pending-reevaluation", "checksum": "c" * 64, "aliases": [], "cvss": None,
                   "modified_at": None}
        item = project(advisory_evidence=pending, declared_criteria={"state": "pending"})
        advisory = item["applicability"]["advisory"]
        self.assertEqual((advisory["checksum"], advisory["evidence_state"], advisory["revision"]),
                         ("c" * 64, "pending-reevaluation", None))
        self.assertEqual(item["applicability"]["declared_criteria"]["state"], "pending")
        # The KEV lookup never uses aliases of an unverified revision, even when the match row carries some.
        self.assertEqual(item["exploitation"]["active"]["state"], "unknown")
        self.assertEqual(item["exploitation"]["active"]["checked_aliases"], [])
        self.assertIsNone(item["severity"]["cvss"])
        self.assertIn("ADVISORY_REVISION_REEVALUATION_PENDING", item["unknowns"])
        self.assertNotIn("ADVISORY_KEV_LINKAGE_MISSING", item["unknowns"])
        self.assertEqual(item["remediation"]["basis"], "advisory-revision-pending")
        self.assertNotIn("2.49.1", item["remediation"]["action"])
        self.assertIn("advisory_revision", item["temporal"]["unverifiable"])
        for blinded in (False, True):
            packet = evaluation_packet(rank_exposures([item])[0], blinded=blinded)
            self.assertEqual(packet["applicability"]["advisory_checksum"], "c" * 64)
            self.assertEqual(packet["applicability"]["advisory_evidence_state"], "pending-reevaluation")
            self.assertIsNone(packet["applicability"]["advisory_revision"])
            self.assertEqual(packet["applicability"]["version_criteria"]["state"], "pending")
            self.assertIn("ADVISORY_REVISION_REEVALUATION_PENDING", packet["unknowns"])

    def test_unavailable_evidence_is_reported_and_unverifiable(self) -> None:
        missing = {"state": "unavailable", "checksum": None, "aliases": [], "cvss": None, "modified_at": None}
        item = project(advisory_evidence=missing, declared_criteria={"state": "unavailable"})
        self.assertIn("ADVISORY_REVISION_EVIDENCE_UNAVAILABLE", item["unknowns"])
        self.assertIn("advisory_revision", item["temporal"]["unverifiable"])
        self.assertEqual(item["exploitation"]["active"]["state"], "unknown")
        self.assertEqual(item["remediation"]["basis"], "advisory-revision-pending")
        self.assertEqual(project()["temporal"]["unverifiable"], [])
        self.assertEqual(project()["applicability"]["advisory"]["evidence_state"], "verified")

    def test_unverified_evidence_never_uses_supplied_criteria_or_aliases(self) -> None:
        """Criteria and aliases handed in beside unverified evidence are still not a basis."""

        for state, criteria_state in (("pending-reevaluation", "pending"), ("unavailable", "unavailable")):
            with self.subTest(state=state):
                evidence = {"state": state, "checksum": "c" * 64, "aliases": [CVE], "cvss": 9.1,
                            "severity": "critical", "modified_at": AS_OF - timedelta(days=1)}
                item = project(advisory_evidence=evidence, declared_criteria=DECLARED, kev_records=LISTED)
                self.assertEqual(item["applicability"]["declared_criteria"]["state"], criteria_state)
                self.assertEqual(item["exploitation"]["active"]["state"], "unknown")
                self.assertEqual(item["exploitation"]["active"]["checked_aliases"], [])
                self.assertIsNone(item["severity"]["cvss"])
                self.assertIsNone(item["severity"]["advisory"])
                for blinded in (False, True):
                    criteria = evaluation_packet(rank_exposures([item])[0], blinded=blinded)["applicability"][
                        "version_criteria"]
                    self.assertEqual(criteria["state"], criteria_state)
                    self.assertNotIn("2.49.1", json.dumps(criteria))

    def test_the_advisor_answer_offers_no_range_of_an_unverified_revision(self) -> None:
        from app.ai_advisor import ReadOnlyHubTools, _critical_exposure_answer, build_tool_context

        pending = {"state": "pending-reevaluation", "checksum": "c" * 64, "aliases": [], "cvss": None,
                   "modified_at": None}
        for name, item in (("verified", project()), ("pending", project(advisory_evidence=pending))):
            with self.subTest(evidence=name):
                tools = ReadOnlyHubTools(
                    sites=[{"site_id": "site-sensitive-alpha", "name": "Alpha", "description": "Alpha"}],
                    sensors=[], assets=[], critical_exposures=[rank_exposures([item])[0]], now=AS_OF,
                )
                context, _, _ = build_tool_context(
                    tools, question="What should I do?", site_id="site-sensitive-alpha", asset_id=None,
                    finding_id=FINDING,
                )
                answer, _ = _critical_exposure_answer(context["critical_exposure"])
                if name == "verified":
                    self.assertIn("(range >=2.0.0, <2.49.1; fixed version 2.49.1)", answer)
                else:
                    self.assertIn("not verified as current", answer)
                    self.assertNotIn("(range ", answer)
                    self.assertNotIn("2.49.1", answer)


class OutcomeIndependentPacketTests(unittest.TestCase):
    """What a blinded packet carries never depends on the decision a finding rule issued for the outcome."""

    def outcome(self, status):
        if status == "affected":
            chosen = decision()
            found = match(component_last_seen_at=AS_OF - timedelta(hours=2))
        else:
            # The uncertainty finding is informational and judges its evidence by its own clock.
            chosen = decision(finding_rule_id="advisory-identity-uncertain", severity="informational",
                              evidence_freshness="stale", action_band="monitor", urgency="routine",
                              decision_rule_id="identity-uncertain", exploitation_status="unknown",
                              reason_codes=["IDENTITY_UNCERTAIN"])
            found = match(match_status="identity-uncertain", matched_identifier="generic:the-git/git",
                          component_last_seen_at=AS_OF - timedelta(hours=2), reason_codes=["identity-uncertain"])
        evidence = {**verified(found), "severity": "high"}
        return rank_exposures([project(decision=chosen, match=found, advisory_evidence=evidence)])[0]

    def test_blinded_packets_of_both_outcomes_are_identical(self) -> None:
        packets = {status: evaluation_packet(self.outcome(status), blinded=True)
                   for status in ("affected", "identity-uncertain")}
        flat = [dict(scalar_paths(packet)) for packet in packets.values()]
        self.assertEqual(set(flat[0]), set(flat[1]))
        self.assertEqual({path for path in flat[0] if flat[0][path] != flat[1][path]}, set())
        for packet in packets.values():
            # Severity is the evaluated advisory revision's, freshness the observation's.
            self.assertEqual((packet["severity"]["level"], packet["impact"]["severity"]), ("high", "high"))
            self.assertEqual(packet["evidence_freshness"], "fresh")
        # The unblinded packet still reports the decision's own severity.
        self.assertEqual(evaluation_packet(self.outcome("identity-uncertain"), blinded=False)["severity"]["level"],
                         "informational")

    def test_unverified_revision_gives_no_severity(self) -> None:
        pending = {"state": "pending-reevaluation", "checksum": "c" * 64, "aliases": [], "cvss": None,
                   "severity": None, "modified_at": None}
        item = rank_exposures([project(advisory_evidence=pending, declared_criteria={"state": "pending"})])[0]
        # The decision's severity came from whatever revision was current when it was issued.
        self.assertEqual((item["severity"]["level"], item["impact"]["severity"]), ("unknown", "unknown"))
        self.assertIn("DECISION_REEVALUATION_PENDING", item["unknowns"])
        # The match's own range and fixed version belong to a revision that is no longer verified.
        self.assertIsNone(item["applicability"]["fixed_version"])
        self.assertIsNone(item["applicability"]["affected_range"])
        for blinded in (False, True):
            packet = evaluation_packet(item, blinded=blinded)
            self.assertEqual((packet["severity"]["level"], packet["impact"]["severity"]), ("unknown", "unknown"))
            self.assertNotIn("2.49.1", json.dumps(packet))


class ObservationFreshnessAtCutoffTests(unittest.TestCase):
    """A blinded packet judges the observation's freshness at the cutoff, never at the time it is read."""

    def packet(self, last_seen, read_time_freshness):
        found = match(component_last_seen_at=last_seen, component_freshness=read_time_freshness)
        return evaluation_packet(rank_exposures([project(match=found)])[0], blinded=True)

    def test_freshness_is_judged_at_as_of(self) -> None:
        cases = {
            timedelta(hours=1): ("fresh", None),
            timedelta(hours=100): ("aging", None),
            timedelta(hours=800): ("stale", "EVIDENCE_STALE"),
        }
        for age, (expected, code) in cases.items():
            with self.subTest(age=age):
                packets = [self.packet(AS_OF - age, value) for value in ("fresh", "aging", "stale")]
                # The read-time freshness the store computes never changes the packet for one cutoff.
                self.assertEqual(len({packet["content_digest"] for packet in packets}), 1)
                self.assertEqual(packets[0]["evidence_freshness"], expected)
                if code:
                    self.assertIn(code, packets[0]["unknowns"])
        for last_seen in (None, AS_OF + timedelta(minutes=1)):
            with self.subTest(last_seen=last_seen):
                packet = self.packet(last_seen, "fresh")
                self.assertEqual(packet["evidence_freshness"], "unknown")
                self.assertIn("EVIDENCE_FRESHNESS_UNKNOWN", packet["unknowns"])

    def test_thresholds_are_the_stores(self) -> None:
        from app.vulnerability_matching import COMPONENT_AGING_HOURS, COMPONENT_FRESH_HOURS
        from app.vulnerability_store import _COMPONENT_FRESHNESS_SQL

        self.assertIn(f"INTERVAL '{COMPONENT_FRESH_HOURS} hours'", _COMPONENT_FRESHNESS_SQL)
        self.assertIn(f"INTERVAL '{COMPONENT_AGING_HOURS} hours'", _COMPONENT_FRESHNESS_SQL)


class IdentityTierFallbackTests(unittest.TestCase):
    """Criteria chosen from entries that name the software only uncertainly are marked as such."""

    def select(self, identity, rows):
        from app.critical_exposure import select_declared_criteria

        return select_declared_criteria(identity, rows)

    def test_name_only_fallback_after_an_excluded_package_entry_is_marked(self) -> None:
        rows = [{**PACKAGE_ADVISORY[0], "platforms": ["windows"]}, PACKAGE_ADVISORY[1]]
        identity = basis(ecosystem="deb", canonical_identifier=PACKAGE, normalized_name="oaw-fixture-lib",
                         vendor=None, asset_platform="linux", mapping=UNMAPPED)
        selected = self.select(identity, rows)
        self.assertEqual((selected["state"], selected["affected_id"], selected["uncertain_entries"]),
                         ("declared", "aff_name_only", True))
        item = project(match=match(ecosystem="deb"), identity_basis=identity, declared_criteria=selected)
        self.assertIn("ADVISORY_ENTRY_IDENTITY_UNCERTAIN", item["unknowns"])

    def test_only_uncertain_entries_are_marked(self) -> None:
        selected = self.select(basis(vendor="git-scm", mapping=UNMAPPED), MULTI_ROW_ADVISORY)
        self.assertEqual((selected["state"], selected["affected_id"], selected["uncertain_entries"]),
                         ("declared", "aff_windows", True))
        established = self.select(basis(), MULTI_ROW_ADVISORY)
        self.assertEqual((established["affected_id"], established["uncertain_entries"]), ("aff_windows", False))

    def test_a_mapping_that_is_no_longer_current_names_its_entry_only_uncertainly(self) -> None:
        from app.vulnerability_matching import entry_identity

        withdrawn = basis(vendor=None, mapping={"state": "withdrawn", "reviewed_product": None,
                                                "candidate_products": [["git-scm", "git"]],
                                                "catalog_version": "controlled-r2"})
        self.assertEqual(entry_identity(withdrawn, MULTI_ROW_ADVISORY[0]), "uncertain")
        self.assertEqual(entry_identity(basis(), MULTI_ROW_ADVISORY[0]), "established")
        selected = self.select(withdrawn, MULTI_ROW_ADVISORY)
        self.assertEqual((selected["state"], selected["affected_id"], selected["uncertain_entries"]),
                         ("declared", "aff_windows", True))


class MalformedIdentityBasisTests(unittest.TestCase):
    """A recorded basis is untrusted JSON: a malformed one is unavailable, never an error."""

    MALFORMED = (
        {"mapping": {"state": "reviewed", "reviewed_product": {"vendor": "git-scm"}}},
        {"mapping": "reviewed"},
        {"ecosystem": "generic", "normalized_name": ["git"], "mapping": {}},
        {"ecosystem": "generic", "mapping": {"candidate_products": [["git-scm"]]}},
        {"ecosystem": "generic", "mapping": {"reviewed_product": {"vendor": "git-scm", "product": "git",
                                                                  "mapping_ref": 7}}},
    )

    def test_malformed_bases_are_unavailable(self) -> None:
        from app.critical_exposure import bind_advisory_evidence, select_declared_criteria

        rows = [affected_row("aff_windows", checksum="c" * 64)]
        for malformed in self.MALFORMED:
            with self.subTest(basis=malformed):
                value = match(evaluated_advisory_checksum="c" * 64, evaluated_status="affected",
                              evaluated_version="2.49.0", evaluation_recorded_at=AS_OF - timedelta(hours=1),
                              component_identity=malformed)
                self.assertEqual(bind_advisory_evidence(value, rows)["state"], "unavailable")
                self.assertEqual(select_declared_criteria(malformed, rows)["state"], "unavailable")
                item = project(identity_basis=malformed, declared_criteria={"state": "unavailable"})
                self.assertIn("COMPONENT_IDENTITY_BASIS_UNAVAILABLE", item["unknowns"])
                self.assertEqual(item["software"]["observed_identity"]["state"], "candidate")


class IdentityBasisComparisonTests(unittest.TestCase):
    def test_only_matcher_inputs_decide_whether_a_basis_changed(self) -> None:
        from app.vulnerability_matching import identity_basis_key

        first = basis()
        renamed_catalog = basis(mapping={**first["mapping"], "catalog_version": "controlled-r9"})
        self.assertEqual(identity_basis_key(first), identity_basis_key(renamed_catalog))
        self.assertNotEqual(identity_basis_key(first), identity_basis_key(basis(asset_platform="linux")))
        self.assertNotEqual(identity_basis_key(first), identity_basis_key(basis(mapping=UNMAPPED)))
        self.assertIsNone(identity_basis_key(None))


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
