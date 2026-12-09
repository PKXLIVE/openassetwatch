"""Shared evidence rules: resolution authority and the advisory evidence state.

Every consumer decides from one rule. A resolution needs current, verified
evidence; pending or unavailable evidence keeps what was committed.
"""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from app.critical_exposure import _exploitation, advisory_evidence_state
from app.findings import _dedupe_key, evaluate_rules


NOW = datetime(2026, 7, 30, 12, 0, tzinfo=timezone.utc)
CHECKSUM = "a" * 64
VULNERABILITY_RULES = ("vulnerable-component", "component-version-unavailable", "advisory-identity-uncertain")


def _match(match_id: str, status: str, evidence_state: str | None, *, component_id: str = "cmp_1") -> dict:
    item = {
        "match_id": match_id,
        "component_id": component_id,
        "advisory_id": "adv_" + match_id,
        "match_status": status,
        "match_confidence": 0.9,
        "installed_version": "1.4.2",
        "component_last_seen_at": NOW - timedelta(hours=1),
        "component_freshness": "fresh",
    }
    if evidence_state is not None:
        item["advisory_evidence_state"] = evidence_state
    return item


def _evaluate(matches: list[dict]):
    asset = {
        "asset_id": "asset-x",
        "site_id": "site-x",
        "source_agent_id": "agent-x",
        "first_seen_at": NOW - timedelta(days=2),
        "last_seen_at": NOW - timedelta(hours=1),
        "observed_at": NOW - timedelta(hours=1),
        "confidence": 0.9,
        "metadata": {"category": "server"},
        "vulnerability_matches": matches,
    }
    return evaluate_rules(sites=[{"site_id": "site-x", "name": "site-x"}], sensors=[], assets=[asset], now=NOW,
                          rule_ids=VULNERABILITY_RULES, site_id="site-x")


class ResolutionAuthorityTests(unittest.TestCase):
    def test_only_verified_current_evidence_grants_a_vulnerable_component_resolution(self) -> None:
        for status in ("fixed", "not-affected", "advisory-withdrawn"):
            for state, eligible in (("verified", True), ("pending-reevaluation", False), ("unavailable", False),
                                    (None, False), ("unexpected", False)):
                with self.subTest(status=status, state=state):
                    snapshot = _evaluate([_match("vmt_1", status, state)])
                    key = _dedupe_key("vulnerable-component", "asset", "site-x", "vmt_1")
                    self.assertEqual(key in snapshot.resolution_eligible_dedupe_keys, eligible)

    def test_uncertainty_findings_resolve_only_when_every_match_of_the_component_is_verified(self) -> None:
        for rule, held in (("component-version-unavailable", "version-unknown"),
                           ("advisory-identity-uncertain", "identity-uncertain")):
            key = _dedupe_key(rule, "asset", "site-x", "cmp_1")
            with self.subTest(rule=rule, case="verified"):
                snapshot = _evaluate([_match("vmt_1", "affected", "verified"), _match("vmt_2", "fixed", "verified")])
                self.assertIn(key, snapshot.resolution_eligible_dedupe_keys)
            for state in ("pending-reevaluation", "unavailable", None):
                with self.subTest(rule=rule, state=state):
                    # The pending match may still hold the uncertain outcome under the current revision.
                    snapshot = _evaluate([_match("vmt_1", "affected", "verified"), _match("vmt_2", "fixed", state)])
                    self.assertNotIn(key, snapshot.resolution_eligible_dedupe_keys)
            with self.subTest(rule=rule, case="held"):
                snapshot = _evaluate([_match("vmt_1", held, "verified")])
                self.assertNotIn(key, snapshot.resolution_eligible_dedupe_keys)

    def test_unverified_affected_evidence_is_a_preserving_candidate_only(self) -> None:
        for state, preserved in (("verified", False), ("pending-reevaluation", True), ("unavailable", True),
                                 (None, True)):
            with self.subTest(state=state):
                (candidate,) = [item for item in _evaluate([_match("vmt_1", "affected", state)]).candidates
                                if item.rule_id == "vulnerable-component"]
                # Unverified applicability never opens or reopens a finding; it only keeps committed content.
                self.assertEqual((candidate.preserve_committed, candidate.applicability_verified),
                                 (preserved, not preserved))
                self.assertEqual(candidate.current_evidence_state,
                                 "verified" if not preserved else "advisory-" + (state or "unavailable"))

    def test_indeterminate_kev_evidence_preserves_committed_exploitation_content(self) -> None:
        for kev_status, preserved in (("known_exploited", False), ("not_in_active_kev", False),
                                      ("alias missing", False), ("KEV data unavailable", True),
                                      ("kev-reevaluation-pending", True)):
            with self.subTest(kev_status=kev_status):
                match = _match("vmt_1", "affected", "verified")
                match["kev"] = {"status": kev_status, "records": []}
                (candidate,) = [item for item in _evaluate([match]).candidates if item.rule_id == "vulnerable-component"]
                # Applicability is verified, so the finding stands and its advisory content updates; only
                # committed exploitation content is kept from an unknown, and the finding says so.
                self.assertEqual((candidate.preserve_committed, candidate.keep_committed_exploitation,
                                  candidate.applicability_verified), (False, preserved, True))
                self.assertEqual(candidate.current_evidence_state,
                                 "exploitation-unavailable" if preserved else "verified")


def _reconcile(store, matches: list[dict], at: datetime):
    from app.finding_store import InMemoryFindingStore  # noqa: F401 - the store under test

    snapshot = _evaluate(matches)
    return store.reconcile(run_id="frun_x", snapshot=snapshot, evaluated_at=at, site_id="site-x",
                           asset_id=None, sensor_id=None)


def _kev_match(*, severity: str, fixed: str, kev_status: str, records: list[dict] | None = None) -> dict:
    match = _match("vmt_1", "affected", "verified")
    match.update(severity=severity, fixed_version=fixed, component_name="pkg",
                 kev={"status": kev_status, "records": records or []})
    return match


class InMemoryStoreExploitationTests(unittest.TestCase):
    """The in-memory store follows the SQL store's rules for unknown exploitation and resolution."""

    def finding(self, store) -> dict:
        (item,) = [f for f in store.findings.values() if f["rule_id"] == "vulnerable-component"]
        return item

    def test_unknown_exploitation_updates_advisory_content_and_keeps_committed_kev_citations(self) -> None:
        from app.finding_store import InMemoryFindingStore

        record = {"cve_id": "CVE-2099-1", "required_action": "Apply the vendor fix.", "cisa_due_date": "2099-01-01",
                  "kev_record_id": "kev_1", "ransomware_campaign_status": "Unknown"}
        store = InMemoryFindingStore()
        _reconcile(store, [_kev_match(severity="medium", fixed="1.5.0", kev_status="known_exploited",
                                      records=[record])], NOW)
        committed = dict(self.finding(store))
        self.assertTrue(any(e["evidence_type"] == "kev-prioritization" for e in committed["evidence"]))
        _reconcile(store, [_kev_match(severity="critical", fixed="9.1.0", kev_status="KEV data unavailable")],
                   NOW + timedelta(minutes=1))
        kept = self.finding(store)
        self.assertEqual((kept["severity"], kept["evidence_state"]), ("critical", "exploitation-unavailable"))
        self.assertEqual((kept["title"], kept["recommendation"]), (committed["title"], committed["recommendation"]))
        self.assertEqual([e["freshness"] for e in kept["evidence"] if e["evidence_type"] == "kev-prioritization"],
                         ["unknown"])

    def test_without_committed_kev_unknown_exploitation_takes_the_verified_content(self) -> None:
        from app.finding_store import InMemoryFindingStore

        store = InMemoryFindingStore()
        _reconcile(store, [_kev_match(severity="medium", fixed="1.5.0", kev_status="KEV data unavailable")], NOW)
        _reconcile(store, [_kev_match(severity="critical", fixed="9.1.0", kev_status="KEV data unavailable")],
                   NOW + timedelta(minutes=1))
        kept = self.finding(store)
        self.assertEqual(kept["severity"], "critical")
        self.assertIn("9.1.0", kept["recommendation"])

    def test_a_resolution_records_the_verified_evidence_it_rests_on(self) -> None:
        from app.finding_store import InMemoryFindingStore

        store = InMemoryFindingStore()
        _reconcile(store, [_kev_match(severity="medium", fixed="1.5.0", kev_status="KEV data unavailable")], NOW)
        self.assertEqual(self.finding(store)["evidence_state"], "exploitation-unavailable")
        _reconcile(store, [_match("vmt_1", "not-affected", "verified")], NOW + timedelta(minutes=1))
        self.assertEqual((self.finding(store)["status"], self.finding(store)["evidence_state"]),
                         ("resolved", "verified"))


class InMemoryStoreParityTests(unittest.TestCase):
    """The in-memory store follows the SQL store's preserve and reopen rules."""

    RECORD = {"cve_id": "CVE-2099-1", "required_action": "Apply the vendor fix.", "cisa_due_date": "2099-01-01",
              "kev_record_id": "kev_1", "ransomware_campaign_status": "Unknown", "source_freshness": "fresh"}

    def finding(self, store) -> dict:
        (item,) = [f for f in store.findings.values() if f["rule_id"] == "vulnerable-component"]
        return item

    def test_a_preserved_finding_presents_its_kev_citations_with_unknown_freshness(self) -> None:
        from app.finding_store import InMemoryFindingStore

        store = InMemoryFindingStore()
        _reconcile(store, [_kev_match(severity="medium", fixed="1.5.0", kev_status="known_exploited",
                                      records=[self.RECORD])], NOW)
        self.assertEqual([e["freshness"] for e in self.finding(store)["evidence"]
                          if e["evidence_type"] == "kev-prioritization"], ["fresh"])
        pending = _match("vmt_1", "affected", "pending-reevaluation")
        _reconcile(store, [pending], NOW + timedelta(minutes=1))
        kept = self.finding(store)
        self.assertEqual(kept["evidence_state"], "advisory-pending-reevaluation")
        self.assertEqual([e["freshness"] for e in kept["evidence"] if e["evidence_type"] == "kev-prioritization"],
                         ["unknown"])

    def test_unverified_evidence_never_lifts_an_expired_suppression(self) -> None:
        from app.finding_store import InMemoryFindingStore

        store = InMemoryFindingStore()
        _reconcile(store, [_kev_match(severity="medium", fixed="1.5.0", kev_status="not_in_active_kev")], NOW)
        self.finding(store).update(status="suppressed", suppressed_until=NOW + timedelta(minutes=1))
        _reconcile(store, [_match("vmt_1", "affected", "pending-reevaluation")], NOW + timedelta(minutes=5))
        self.assertEqual(self.finding(store)["status"], "suppressed")

    def test_a_reopened_finding_carries_no_kev_citation_from_its_previous_episode(self) -> None:
        from app.finding_store import InMemoryFindingStore

        store = InMemoryFindingStore()
        _reconcile(store, [_kev_match(severity="medium", fixed="1.5.0", kev_status="known_exploited",
                                      records=[self.RECORD])], NOW)
        _reconcile(store, [_match("vmt_1", "not-affected", "verified")], NOW + timedelta(minutes=1))
        self.assertEqual(self.finding(store)["status"], "resolved")
        _reconcile(store, [_kev_match(severity="medium", fixed="1.6.0", kev_status="KEV data unavailable")],
                   NOW + timedelta(minutes=2))
        reopened = self.finding(store)
        self.assertEqual(reopened["status"], "active")
        self.assertEqual([e for e in reopened["evidence"] if e["evidence_type"].startswith("kev-")], [])
        self.assertNotIn("KEV", reopened["title"])


class PreservingCandidateTests(unittest.TestCase):
    def test_a_component_condition_held_only_by_unverified_matches_never_opens_a_finding(self) -> None:
        for rule, held in (("component-version-unavailable", "version-unknown"),
                           ("advisory-identity-uncertain", "identity-uncertain")):
            for state, verified in (("verified", True), ("pending-reevaluation", False), ("unavailable", False),
                                    (None, False)):
                with self.subTest(rule=rule, state=state):
                    (candidate,) = [item for item in _evaluate([_match("vmt_1", held, state)]).candidates
                                    if item.rule_id == rule]
                    self.assertEqual((candidate.applicability_verified, candidate.preserve_committed),
                                     (verified, not verified))
                    self.assertEqual(candidate.current_evidence_state,
                                     "verified" if verified else "advisory-" + (state or "unavailable"))
            with self.subTest(rule=rule, case="one verified holder"):
                (candidate,) = [item for item in _evaluate([_match("vmt_1", held, "pending-reevaluation"),
                                                            _match("vmt_2", held, "verified")]).candidates
                                if item.rule_id == rule]
                self.assertTrue(candidate.applicability_verified)


class KevRiskTests(unittest.TestCase):
    def test_exploitation_evidence_of_a_finding_that_is_not_current_adds_no_priority(self) -> None:
        from app.risk import _kev_contributions

        def finding(state: str | None) -> dict:
            return {"finding_id": "fnd_1", "rule_id": "vulnerable-component", "confidence": 1.0,
                    "evidence_state": state,
                    "evidence": [{"evidence_type": "kev-prioritization", "evidence_ref": "kev_1",
                                  "freshness": "fresh"}]}

        for state, counted in ((None, True), ("verified", True), ("advisory-pending-reevaluation", False),
                               ("advisory-unavailable", False), ("exploitation-unavailable", False)):
            with self.subTest(state=state):
                factors, score = _kev_contributions([finding(state)])
                self.assertEqual((len(factors) == 1, score > 0), (counted, counted))


class PublishedProvenanceTests(unittest.TestCase):
    def test_an_unverified_match_publishes_no_catalog_provenance(self) -> None:
        from app.vulnerability_store import _bind_advisory_evidence

        fields = ("published_at", "withdrawn_at", "catalog_version", "source_license", "provenance")
        row = {field: "current-value" for field in fields}
        for state in ("pending-reevaluation", "unavailable"):
            with self.subTest(state=state):
                item = _bind_advisory_evidence({**row, "advisory_evidence_state": state})
                self.assertEqual({field: item[field] for field in fields}, dict.fromkeys(fields))
        verified = _bind_advisory_evidence({**row, "advisory_evidence_state": "verified"})
        self.assertEqual({field: verified[field] for field in fields}, row)


def _row(**values) -> dict:
    row = {
        "evaluated_advisory_checksum": CHECKSUM,
        "evaluated_status": "affected",
        "evaluated_version": "1.4.2",
        "match_status": "affected",
        "installed_version": "1.4.2",
        "evaluation_recorded_at": NOW,
        "evaluated_at": NOW,
        "component_identity": {"mapping": {"state": "none"}},
        "catalog_advisory_checksum": CHECKSUM,
        "advisory_current": True,
        "evaluated_advisory_activation": 7,
        "advisory_activation": 7,
    }
    row.update(values)
    return row


class SharedEvidenceStateTests(unittest.TestCase):
    def test_the_evaluated_activation_binds_the_evidence_as_well_as_the_content(self) -> None:
        self.assertEqual(advisory_evidence_state(_row()), "verified")
        # Identical content reactivated (or withdrawn) since the evaluation is another activation.
        self.assertEqual(advisory_evidence_state(_row(advisory_activation=9)), "pending-reevaluation")
        self.assertEqual(advisory_evidence_state(_row(match_status="advisory-withdrawn", evaluated_status="advisory-withdrawn",
                                                      advisory_activation=9)), "pending-reevaluation")
        # A legacy evaluation without an activation binding is never verified.
        self.assertEqual(advisory_evidence_state(_row(evaluated_advisory_activation=None)), "pending-reevaluation")

    def test_no_independent_current_revision_means_unavailable(self) -> None:
        row = _row()
        del row["catalog_advisory_checksum"]
        row["advisory_checksum"] = CHECKSUM
        # The evaluated checksum compared with itself proves nothing.
        self.assertEqual(advisory_evidence_state(row), "unavailable")


class DecisionConsistencyTests(unittest.TestCase):
    CATALOG = {"active_catalog": {"catalog_version": "2099.01.01"}, "freshness": "fresh"}
    EVIDENCE = {"state": "verified", "aliases": ["CVE-2099-10001"]}

    def test_a_listed_alias_with_other_ransomware_evidence_than_the_decision_is_pending(self) -> None:
        listed = {"CVE-2099-10001": {"kev_record_id": "kev_1", "cve_id": "CVE-2099-10001",
                                     "ransomware_campaign_status": "Unknown"}}
        ransomware_decision = {"exploitation_status": "known-exploited",
                               "reason_codes": ["EXPLOITATION_KNOWN", "EXPLOITATION_RANSOMWARE_KNOWN"]}
        active, codes = _exploitation(ransomware_decision, self.EVIDENCE, self.CATALOG, listed)
        self.assertEqual((active["state"], active["decision_consistent"]), ("reported-in-kev", False))
        self.assertIn("DECISION_REEVALUATION_PENDING", codes)
        plain_decision = {"exploitation_status": "known-exploited", "reason_codes": ["EXPLOITATION_KNOWN"]}
        active, codes = _exploitation(plain_decision, self.EVIDENCE, self.CATALOG, listed)
        self.assertEqual(active["decision_consistent"], True)
        self.assertNotIn("DECISION_REEVALUATION_PENDING", codes)
        listed["CVE-2099-10001"]["ransomware_campaign_status"] = "Known"
        active, codes = _exploitation(plain_decision, self.EVIDENCE, self.CATALOG, listed)
        self.assertEqual(active["decision_consistent"], False)


if __name__ == "__main__":
    unittest.main()
