"""Explainable service exposure from operator-reviewed configuration evidence (CTEM-GAP-03).

Pure tests of the derivation: vocabulary, freshness, the exact expiry boundary,
contradiction, supersession, withdrawal, knowledge cutoffs, and integrity.
"""

from __future__ import annotations

import itertools
import typing
import unittest
from datetime import datetime, timedelta, timezone

from app.decisions import ExposureState
from app.exposure_evidence import (
    ASSERTIONS,
    BOUNDARIES,
    DERIVATION_VERSION,
    MAX_VALIDITY,
    ExposureValueError,
    derive_service_exposure,
    evidence_digest,
    normalize_service,
    validate_evidence_window,
)
from app.exposure_evidence_store import check_integrity

T = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
US = timedelta(microseconds=1)
_ids = itertools.count(1)


def ev(boundary: str, assertion: str, *, observed: datetime = T, recorded: datetime | None = None,
       valid_until: datetime | None = None, supersedes: str | None = None, evidence_id: str | None = None,
       service_key: str = "tcp/443", integrity_state: str = "consistent") -> dict:
    return {
        "evidence_id": evidence_id or f"exv_{next(_ids):032x}",
        "site_id": "site-a",
        "asset_id": "asset-1",
        "service_key": service_key,
        "boundary": boundary,
        "assertion": assertion,
        "evidence_kind": "configuration-review",
        "evidence_reference": "CFG-REVIEW-1",
        "reviewer_label": "sam",
        "observed_at": observed,
        "valid_until": valid_until or observed + timedelta(days=30),
        "recorded_at": recorded or observed + timedelta(minutes=5),
        "reason": "firewall rule review",
        "supersedes_evidence_id": supersedes,
        "principal": "api-admin-token",
        "actor_verification": "unverified",
        "integrity_state": integrity_state,
    }


def withdrawal(record: dict, at: datetime) -> dict:
    return {"evidence_id": record["evidence_id"], "occurred_at": at, "actor_label": "sam",
            "reason": "recorded against the wrong service"}


def derive(records, withdrawals=(), *, as_of: datetime = T + timedelta(days=1)) -> dict:
    return derive_service_exposure(list(records), list(withdrawals), as_of=as_of, history_consistent=True)


def boundary(result: dict, name: str) -> dict:
    return next(item for item in result["boundaries"] if item["boundary"] == name)


def evidence_state(result: dict, evidence_id: str) -> str:
    return next(item for item in result["evidence"] if item["evidence_id"] == evidence_id)["state_at_cutoff"]


class VocabularyTests(unittest.TestCase):
    def test_vocabulary_is_bounded(self) -> None:
        self.assertEqual(BOUNDARIES, ("internet", "external", "internal"))
        self.assertEqual(ASSERTIONS, ("reachable", "segmented", "not-reachable"))
        self.assertEqual(DERIVATION_VERSION, "oaw.exposure.derivation.v1")

    def test_service_identifiers_are_canonical(self) -> None:
        self.assertEqual(normalize_service("TCP", 443), "tcp/443")
        self.assertEqual(normalize_service("udp", 1), "udp/1")
        self.assertEqual(normalize_service("sctp", 65535), "sctp/65535")
        for protocol, port in (("icmp", 1), ("tcp", 0), ("tcp", 65536), ("tcp", True), ("tcp", "443"), ("", 80)):
            with self.subTest(protocol=protocol, port=port), self.assertRaises(ExposureValueError):
                normalize_service(protocol, port)

    def test_evidence_window_is_dated_fresh_and_not_in_the_future(self) -> None:
        validate_evidence_window(observed_at=T, valid_until=T + MAX_VALIDITY, recorded_at=T + timedelta(hours=1))
        cases = (
            # observed after it was recorded
            dict(observed_at=T + timedelta(hours=2), valid_until=T + timedelta(days=1), recorded_at=T),
            # already expired when recorded
            dict(observed_at=T - timedelta(days=2), valid_until=T, recorded_at=T),
            # longer than the maximum validity
            dict(observed_at=T, valid_until=T + MAX_VALIDITY + US, recorded_at=T),
            # no timezone
            dict(observed_at=T.replace(tzinfo=None), valid_until=T + timedelta(days=1), recorded_at=T),
        )
        for case in cases:
            with self.subTest(case=case), self.assertRaises(ExposureValueError):
                validate_evidence_window(**case)

    def test_derivation_never_returns_not_applicable_and_stays_in_the_vocabulary(self) -> None:
        allowed = set(typing.get_args(ExposureState))
        options = (None,) + ASSERTIONS
        for combination in itertools.product(options, repeat=3):
            records = [ev(name, assertion) for name, assertion in zip(BOUNDARIES, combination) if assertion]
            with self.subTest(combination=combination):
                state = derive(records)["exposure_state"]
                self.assertIn(state, allowed)
                self.assertNotEqual(state, "not-applicable")

    def test_records_of_different_services_are_refused(self) -> None:
        with self.assertRaises(ValueError):
            derive([ev("internet", "reachable"), ev("internal", "reachable", service_key="tcp/22")])


class DerivationTests(unittest.TestCase):
    def test_no_evidence_is_unknown_with_an_explanation(self) -> None:
        result = derive([])
        self.assertEqual(result["exposure_state"], "unknown")
        self.assertEqual(result["reason_codes"], ["EXPOSURE_EVIDENCE_MISSING"])
        self.assertEqual({item["status"] for item in result["boundaries"]}, {"no-evidence"})
        self.assertTrue(result["explanation"])
        self.assertEqual(result["derivation_version"], DERIVATION_VERSION)

    def test_internet_reachability_names_its_supporting_record(self) -> None:
        record = ev("internet", "reachable")
        result = derive([record])
        self.assertEqual(result["exposure_state"], "internet-reachable")
        self.assertEqual(result["reason_codes"], ["EXPOSURE_INTERNET_REACHABLE"])
        self.assertEqual(boundary(result, "internet")["evidence_ids"], [record["evidence_id"]])
        self.assertEqual(result["limitations"], [])

    def test_internal_reachability_is_not_internet_reachability(self) -> None:
        result = derive([ev("internal", "reachable")])
        self.assertEqual(result["exposure_state"], "internally-reachable")
        self.assertEqual(result["reason_codes"], ["EXPOSURE_INTERNALLY_REACHABLE"])
        # The more exposed boundaries have no evidence, and the result says so.
        self.assertEqual(result["limitations"],
                         ["INTERNET_BOUNDARY_NOT_ESTABLISHED", "EXTERNAL_BOUNDARY_NOT_ESTABLISHED"])
        result = derive([ev("internal", "reachable"), ev("internet", "not-reachable"),
                         ev("external", "not-reachable")])
        self.assertEqual(result["exposure_state"], "internally-reachable")
        self.assertEqual(result["limitations"], [])

    def test_external_reachability(self) -> None:
        result = derive([ev("external", "reachable"), ev("internet", "not-reachable")])
        self.assertEqual(result["exposure_state"], "externally-reachable")
        self.assertEqual(result["limitations"], [])

    def test_not_reachable_needs_fresh_affirmative_evidence_for_every_boundary(self) -> None:
        self.assertEqual(derive([ev("internet", "not-reachable")])["exposure_state"], "unknown")
        self.assertEqual(
            derive([ev("internet", "not-reachable"), ev("external", "not-reachable")])["exposure_state"], "unknown")
        result = derive([ev(name, "not-reachable") for name in BOUNDARIES])
        self.assertEqual(result["exposure_state"], "not-reachable")
        self.assertEqual(result["reason_codes"], ["EXPOSURE_NOT_REACHABLE"])

    def test_a_reviewed_control_on_any_boundary_is_segmented(self) -> None:
        result = derive([ev("internet", "not-reachable"), ev("external", "not-reachable"),
                         ev("internal", "segmented")])
        self.assertEqual(result["exposure_state"], "segmented")
        self.assertEqual(result["reason_codes"], ["EXPOSURE_SEGMENTED"])
        self.assertEqual(derive([ev("internet", "segmented")])["exposure_state"], "unknown")

    def test_expiry_boundary_is_exact(self) -> None:
        record = ev("internet", "reachable", valid_until=T + timedelta(days=10))
        before = derive([record], as_of=T + timedelta(days=10) - US)
        self.assertEqual(before["exposure_state"], "internet-reachable")
        self.assertEqual(evidence_state(before, record["evidence_id"]), "active")
        at = derive([record], as_of=T + timedelta(days=10))
        self.assertEqual(at["exposure_state"], "unknown")
        # Internet evidence expired; the other two boundaries never had any.
        self.assertEqual(at["reason_codes"], ["EXPOSURE_EVIDENCE_EXPIRED", "EXPOSURE_EVIDENCE_MISSING"])
        self.assertEqual(boundary(at, "internet")["status"], "expired")
        self.assertEqual(boundary(at, "internet")["evidence_ids"], [record["evidence_id"]])
        self.assertEqual(evidence_state(at, record["evidence_id"]), "expired")

    def test_expired_not_reachable_evidence_never_remains_not_reachable(self) -> None:
        records = [ev(name, "not-reachable", valid_until=T + timedelta(days=3)) for name in BOUNDARIES]
        self.assertEqual(derive(records, as_of=T + timedelta(days=2))["exposure_state"], "not-reachable")
        expired = derive(records, as_of=T + timedelta(days=3))
        self.assertEqual(expired["exposure_state"], "unknown")
        self.assertEqual(expired["reason_codes"], ["EXPOSURE_EVIDENCE_EXPIRED"])

    def test_missing_and_expired_are_both_reported(self) -> None:
        records = [ev("internet", "not-reachable", valid_until=T + timedelta(days=1))]
        result = derive(records, as_of=T + timedelta(days=2))
        self.assertEqual(result["reason_codes"], ["EXPOSURE_EVIDENCE_EXPIRED", "EXPOSURE_EVIDENCE_MISSING"])

    def test_contradictory_evidence_is_unknown_and_names_both_records(self) -> None:
        first, second = ev("internet", "reachable"), ev("internet", "not-reachable")
        result = derive([first, second, ev("internal", "reachable")])
        self.assertEqual(result["exposure_state"], "unknown")
        self.assertEqual(result["reason_codes"], ["EXPOSURE_EVIDENCE_CONFLICT"])
        self.assertEqual(boundary(result, "internet")["status"], "conflicting")
        self.assertEqual(sorted(boundary(result, "internet")["evidence_ids"]),
                         sorted([first["evidence_id"], second["evidence_id"]]))

    def test_a_conflict_also_reports_missing_and_expired_more_exposed_boundaries(self) -> None:
        records = [ev("internet", "reachable", valid_until=T + timedelta(hours=1)),
                   ev("internal", "reachable"), ev("internal", "not-reachable")]
        result = derive(records, as_of=T + timedelta(days=1))
        self.assertEqual(result["exposure_state"], "unknown")
        self.assertEqual(result["reason_codes"],
                         ["EXPOSURE_EVIDENCE_CONFLICT", "EXPOSURE_EVIDENCE_EXPIRED", "EXPOSURE_EVIDENCE_MISSING"])

    def test_a_less_exposed_conflict_does_not_hide_internet_reachability(self) -> None:
        result = derive([ev("internet", "reachable"), ev("internal", "reachable"), ev("internal", "not-reachable")])
        self.assertEqual(result["exposure_state"], "internet-reachable")
        self.assertEqual(boundary(result, "internal")["status"], "conflicting")

    def test_agreeing_records_corroborate(self) -> None:
        first, second = ev("internet", "reachable"), ev("internet", "reachable")
        result = derive([first, second])
        self.assertEqual(result["exposure_state"], "internet-reachable")
        self.assertEqual(len(boundary(result, "internet")["evidence_ids"]), 2)

    def test_a_later_review_supersedes_without_changing_an_earlier_cutoff(self) -> None:
        first = ev("internet", "reachable")
        earlier = derive([first], as_of=T + timedelta(days=1))
        second = ev("internet", "not-reachable", observed=T + timedelta(days=2), supersedes=first["evidence_id"])
        records = [first, second, ev("external", "not-reachable"), ev("internal", "not-reachable")]
        # A cutoff before the later review was recorded gives the same answer as before it existed.
        self.assertEqual(derive([first], as_of=T + timedelta(days=1)), earlier)
        replay = derive(records, as_of=T + timedelta(days=1))
        self.assertEqual(replay["exposure_state"], "internet-reachable")
        self.assertEqual([item["evidence_id"] for item in replay["evidence"] if item["boundary"] == "internet"],
                         [first["evidence_id"]])
        later = derive(records, as_of=T + timedelta(days=3))
        self.assertEqual(later["exposure_state"], "not-reachable")
        self.assertEqual(evidence_state(later, first["evidence_id"]), "superseded")
        superseded = next(item for item in later["evidence"] if item["evidence_id"] == first["evidence_id"])
        self.assertEqual(superseded["superseded_by"], second["evidence_id"])
        self.assertEqual(superseded["superseded_at"], second["recorded_at"])

    def test_evidence_recorded_at_or_after_the_cutoff_is_not_known(self) -> None:
        late = ev("internet", "reachable", observed=T, recorded=T + timedelta(days=2))
        self.assertEqual(derive([late], as_of=T + timedelta(days=1))["exposure_state"], "unknown")
        self.assertEqual(derive([late], as_of=T + timedelta(days=1))["evidence"], [])
        self.assertEqual(derive([late], as_of=T + timedelta(days=2))["exposure_state"], "unknown")
        self.assertEqual(derive([late], as_of=T + timedelta(days=2) + US)["exposure_state"], "internet-reachable")

    def test_withdrawal_applies_from_its_time_only(self) -> None:
        record = ev("internet", "reachable")
        pulled = withdrawal(record, T + timedelta(days=2))
        self.assertEqual(derive([record], [pulled], as_of=T + timedelta(days=1))["exposure_state"],
                         "internet-reachable")
        result = derive([record], [pulled], as_of=T + timedelta(days=3))
        self.assertEqual(result["exposure_state"], "unknown")
        self.assertEqual(result["reason_codes"], ["EXPOSURE_EVIDENCE_MISSING"])
        withdrawn = result["evidence"][0]
        self.assertEqual((withdrawn["state_at_cutoff"], withdrawn["withdrawn_by"]), ("withdrawn", "sam"))

    def test_an_inconsistent_record_makes_the_result_unknown(self) -> None:
        result = derive([ev("internet", "reachable"), ev("internal", "reachable", integrity_state="inconsistent")])
        self.assertEqual(result["exposure_state"], "unknown")
        self.assertEqual(result["reason_codes"], ["EXPOSURE_EVIDENCE_INCONSISTENT"])

    def test_a_record_without_its_audit_event_makes_every_record_of_the_service_inconsistent(self) -> None:
        earlier = ev("internet", "not-reachable")
        later = ev("internet", "reachable", recorded=T + timedelta(days=2))
        subject = {"revision": 1}
        events = [{"revision": 1, "event_type": "recorded", "evidence_id": earlier["evidence_id"],
                   "record_digest": evidence_digest(earlier), "actor_label": earlier["reviewer_label"],
                   "occurred_at": earlier["recorded_at"], "reason": earlier["reason"]}]
        consistent, marked = check_integrity(subject, [earlier, later], events)
        self.assertFalse(consistent)
        self.assertEqual([item["integrity_state"] for item in marked], ["inconsistent", "inconsistent"])

    def test_a_failed_history_check_makes_every_cutoff_unknown(self) -> None:
        records = [ev(name, "not-reachable") for name in BOUNDARIES]
        self.assertEqual(derive(records)["exposure_state"], "not-reachable")
        for known in (records, []):
            with self.subTest(known=len(known)):
                result = derive_service_exposure(known, [], as_of=T + timedelta(days=1), history_consistent=False)
                self.assertEqual((result["exposure_state"], result["reason_codes"], result["limitations"]),
                                 ("unknown", ["EXPOSURE_EVIDENCE_INCONSISTENT"], []))

    def test_cutoff_must_be_timezone_aware(self) -> None:
        with self.assertRaises(ExposureValueError):
            derive([], as_of=T.replace(tzinfo=None))


if __name__ == "__main__":
    unittest.main()
