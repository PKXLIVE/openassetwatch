"""Explainable service exposure from operator-reviewed configuration evidence (CTEM-GAP-03).

Pure tests of the derivation: vocabulary, freshness, the exact expiry boundary,
contradiction, supersession, withdrawal, knowledge cutoffs, and integrity.
"""

from __future__ import annotations

import itertools
import tracemalloc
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
from tests.memory_limit import guard_for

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
        consistent, marked = check_integrity(subject(1), [earlier, later], [recorded(1, earlier)])
        self.assertFalse(consistent)
        self.assertEqual([item["integrity_state"] for item in marked], ["inconsistent", "inconsistent"])

    def test_a_failed_history_check_makes_every_cutoff_unknown(self) -> None:
        records = [ev(name, "not-reachable") for name in BOUNDARIES]
        self.assertEqual(derive(records)["exposure_state"], "not-reachable")
        for known in (records, []):
            with self.subTest(known=len(known)):
                result = derive_service_exposure(known, [], as_of=T + timedelta(days=1), history_consistent=False)
                self.assertEqual((result["exposure_state"], result["reason_codes"]),
                                 ("unknown", ["EXPOSURE_EVIDENCE_INCONSISTENT"]))

    def test_a_failed_history_check_trusts_no_boundary_and_keeps_the_records_for_audit(self) -> None:
        records = [ev("internet", "not-reachable"), ev("external", "segmented"), ev("internal", "reachable")]
        for name, known, consistent in (
            ("service check failed", records, False),
            ("one record inconsistent", records[:2] + [{**records[2], "integrity_state": "inconsistent"}], True),
            ("service check failed, nothing known", [], False),
        ):
            with self.subTest(name):
                result = derive_service_exposure(known, [], as_of=T + timedelta(days=1),
                                                 history_consistent=consistent)
                self.assertEqual((result["exposure_state"], result["reason_codes"]),
                                 ("unknown", ["EXPOSURE_EVIDENCE_INCONSISTENT"]))
                self.assertEqual(result["boundaries"],
                                 [{"boundary": item, "status": "unknown", "evidence_ids": []} for item in BOUNDARIES])
                self.assertEqual(result["limitations"],
                                 [f"{item.upper()}_BOUNDARY_NOT_ESTABLISHED" for item in BOUNDARIES])
                self.assertEqual([item["evidence_id"] for item in result["evidence"]],
                                 [item["evidence_id"] for item in known])

    def test_cutoff_must_be_timezone_aware(self) -> None:
        with self.assertRaises(ExposureValueError):
            derive([], as_of=T.replace(tzinfo=None))


def subject(revision: int) -> dict:
    return {"site_id": "site-a", "asset_id": "asset-1", "service_key": "tcp/443", "revision": revision}


def event(revision: int, event_type: str, record: dict, at: datetime) -> dict:
    return {"site_id": record["site_id"], "asset_id": record["asset_id"], "service_key": record["service_key"],
            "revision": revision, "event_type": event_type, "evidence_id": record["evidence_id"],
            "record_digest": evidence_digest(record), "actor_label": record["reviewer_label"],
            "occurred_at": at, "reason": record["reason"]}


def recorded(revision: int, record: dict) -> dict:
    return event(revision, "recorded", record, record["recorded_at"])


class HistoryChronologyTests(unittest.TestCase):
    """The audit history must be one that the store could have written."""

    def setUp(self) -> None:
        # Internet: reachable (r1), contradicted by not-reachable (n2); internal and
        # external not-reachable. r1 is later withdrawn, which leaves not-reachable.
        self.r1 = ev("internet", "reachable", recorded=T + timedelta(minutes=10))
        self.n2 = ev("internet", "not-reachable", recorded=T + timedelta(minutes=20))
        self.i3 = ev("internal", "not-reachable", recorded=T + timedelta(minutes=30))
        self.e4 = ev("external", "not-reachable", recorded=T + timedelta(minutes=40))
        self.records = [self.r1, self.n2, self.i3, self.e4]
        self.withdrawn_at = T + timedelta(hours=2)
        self.events = [recorded(1, self.r1), recorded(2, self.n2), recorded(3, self.i3), recorded(4, self.e4),
                       event(5, "withdrawn", self.r1, self.withdrawn_at)]

    def check(self, records=None, events=None, revision=None) -> tuple[bool, list]:
        events = self.events if events is None else events
        return check_integrity(subject(revision or len(events)), self.records if records is None else records,
                               events)

    def test_a_history_the_store_could_write_is_consistent(self) -> None:
        superseding = ev("internal", "not-reachable", recorded=T + timedelta(hours=3),
                         supersedes=self.i3["evidence_id"])
        consistent, _ = self.check(self.records + [superseding], self.events + [recorded(6, superseding)])
        self.assertTrue(consistent)
        # A withdrawal may carry the same time as the recording it withdraws.
        same_time = self.events[:4] + [event(5, "withdrawn", self.e4, self.e4["recorded_at"])]
        self.assertTrue(self.check(events=same_time)[0])

    def test_a_withdrawal_dated_before_its_record_is_inconsistent_and_cannot_resolve_a_conflict(self) -> None:
        cutoff = T + timedelta(hours=1)
        before_r1 = T + timedelta(minutes=5)
        events = self.events[:4] + [event(5, "withdrawn", self.r1, before_r1)]
        consistent, marked = self.check(events=events)
        self.assertFalse(consistent)
        self.assertEqual({item["integrity_state"] for item in marked}, {"inconsistent"})
        withdrawals = [item for item in events if item["event_type"] == "withdrawn"]
        result = derive_service_exposure(marked, withdrawals, as_of=cutoff, history_consistent=consistent)
        self.assertEqual((result["exposure_state"], result["reason_codes"]),
                         ("unknown", ["EXPOSURE_EVIDENCE_INCONSISTENT"]))

    def test_each_broken_relationship_makes_the_history_inconsistent(self) -> None:
        r1, n2, i3, e4 = self.r1, self.n2, self.i3, self.e4
        base = self.events[:4]
        other_service = ev("internet", "reachable", service_key="tcp/80", recorded=T + timedelta(minutes=50))
        cases = {
            "withdrawal revision before its recording": (
                None, [event(1, "withdrawn", r1, self.withdrawn_at), recorded(2, r1), recorded(3, n2),
                       recorded(4, i3), recorded(5, e4)]),
            "event times go backwards": (
                None, [recorded(1, r1), recorded(2, n2), recorded(3, e4), recorded(4, i3),
                       event(5, "withdrawn", r1, self.withdrawn_at)]),
            "a record withdrawn twice": (
                None, self.events + [event(6, "withdrawn", r1, self.withdrawn_at + US)]),
            "a record recorded twice": (
                None, self.events + [event(6, "recorded", e4, self.withdrawn_at + US)]),
            "an unknown event type": (
                None, base + [event(5, "erased", r1, self.withdrawn_at)]),
            "an event for another service": (
                self.records + [other_service], self.events + [recorded(6, other_service)]),
        }
        missing = ev("internet", "not-reachable", recorded=T + timedelta(hours=3), supersedes="exv_" + "f" * 32)
        cases["supersedes a record that does not exist"] = (self.records + [missing],
                                                             self.events + [recorded(6, missing)])
        other_boundary = ev("internal", "not-reachable", recorded=T + timedelta(hours=3),
                            supersedes=e4["evidence_id"])
        cases["supersedes a record of another boundary"] = (self.records + [other_boundary],
                                                            self.events + [recorded(6, other_boundary)])
        early = ev("external", "not-reachable", recorded=T + timedelta(minutes=35), supersedes=e4["evidence_id"])
        cases["supersedes a record recorded after it"] = (
            self.records + [early], base[:3] + [recorded(4, early), recorded(5, e4),
                                                 event(6, "withdrawn", r1, self.withdrawn_at)])
        first = ev("internal", "not-reachable", recorded=T + timedelta(hours=3), supersedes=i3["evidence_id"])
        second = ev("internal", "not-reachable", recorded=T + timedelta(hours=4), supersedes=i3["evidence_id"])
        cases["a record superseded twice"] = (self.records + [first, second],
                                              self.events + [recorded(6, first), recorded(7, second)])
        retired = ev("internet", "not-reachable", recorded=T + timedelta(hours=3), supersedes=r1["evidence_id"])
        cases["a record superseded after it was withdrawn"] = (self.records + [retired],
                                                               self.events + [recorded(6, retired)])
        for name, (records, events) in cases.items():
            with self.subTest(name):
                consistent, marked = self.check(records, events)
                self.assertFalse(consistent)
                self.assertEqual({item["integrity_state"] for item in marked}, {"inconsistent"})


# The stored revision column is a PostgreSQL INTEGER.
MAX_STORED_REVISION = 2**31 - 1
# Memory the history check may allocate for a three-event service, whatever its counter says.
CHECK_BUDGET = 1 * 2**20


class RevisionCounterTests(unittest.TestCase):
    """The stored revision is data under check: it is compared with the events present before it is used."""

    def setUp(self) -> None:
        self.a = ev("internet", "reachable", recorded=T + timedelta(minutes=10))
        self.b = ev("internal", "not-reachable", recorded=T + timedelta(minutes=20))
        self.records = [self.a, self.b]
        self.events = [recorded(1, self.a), recorded(2, self.b),
                       event(3, "withdrawn", self.a, T + timedelta(hours=1))]

    def assert_refused(self, revision: int, events: list | None = None) -> None:
        consistent, marked = check_integrity(subject(revision), self.records,
                                             self.events if events is None else events)
        self.assertFalse(consistent)
        self.assertEqual({item["integrity_state"] for item in marked}, {"inconsistent"})

    def test_a_counter_beyond_the_events_present_is_refused_without_building_its_sequence(self) -> None:
        for revision in (len(self.events) + 1, len(self.events) + 1_000_000, MAX_STORED_REVISION, 2**63 - 1,
                         10**30):
            with self.subTest(revision=revision), guard_for(revision):
                tracemalloc.start()
                try:
                    self.assert_refused(revision)
                    _, peak = tracemalloc.get_traced_memory()
                finally:
                    tracemalloc.stop()
                self.assertLess(peak, CHECK_BUDGET)

    def test_a_counter_below_the_events_present_is_refused(self) -> None:
        for revision in (len(self.events) - 1, 1, 0, -1):
            with self.subTest(revision=revision):
                self.assert_refused(revision)

    @staticmethod
    def derived(subject_row: dict | None, records: list, events: list) -> tuple[bool, dict]:
        """The integrity check and derivation, as the store's read applies them."""

        consistent, marked = check_integrity(subject_row, records, events)
        withdrawals = [item for item in events if item["event_type"] == "withdrawn"]
        return consistent, derive_service_exposure(marked, withdrawals, as_of=T + timedelta(days=1),
                                                   history_consistent=consistent)

    def test_a_present_subject_with_a_nonpositive_revision_and_no_history_is_inconsistent(self) -> None:
        # A stored subject's revision is at least 1, so a present subject with
        # revision 0 or below is damaged even when it has no records or events.
        # Revision 0 matches the empty event count, so only the positive-revision
        # guard refuses it; -1 is also refused by the count comparison.
        for revision in (0, -1):
            with self.subTest(revision=revision):
                consistent, result = self.derived(subject(revision), [], [])
                self.assertFalse(consistent)
                self.assertEqual((result["exposure_state"], result["reason_codes"], result["limitations"]),
                                 ("unknown", ["EXPOSURE_EVIDENCE_INCONSISTENT"],
                                  [f"{item.upper()}_BOUNDARY_NOT_ESTABLISHED" for item in BOUNDARIES]))
                self.assertEqual(result["boundaries"],
                                 [{"boundary": item, "status": "unknown", "evidence_ids": []} for item in BOUNDARIES])
                self.assertEqual(result["evidence"], [])

    def test_absent_history_is_missing_evidence_not_an_inconsistency(self) -> None:
        consistent, result = self.derived(None, [], [])
        self.assertTrue(consistent)
        self.assertEqual((result["exposure_state"], result["reason_codes"]),
                         ("unknown", ["EXPOSURE_EVIDENCE_MISSING"]))

    def test_a_valid_positive_revision_history_keeps_its_result(self) -> None:
        consistent, result = self.derived(subject(1), [self.a], [recorded(1, self.a)])
        self.assertTrue(consistent)
        self.assertEqual(result["exposure_state"], "internet-reachable")
        self.assertEqual(result, derive([self.a]))

    def test_gaps_and_duplicates_with_a_matching_count_are_refused(self) -> None:
        withdrawn = self.events[2]
        cases = {
            "gap": [self.events[0], self.events[1], {**withdrawn, "revision": 4}],
            "duplicate": [self.events[0], self.events[1], {**withdrawn, "revision": 2}],
            "starts after one": [{**item, "revision": item["revision"] + 1} for item in self.events],
            "starts at zero": [{**item, "revision": item["revision"] - 1} for item in self.events],
        }
        for name, events in cases.items():
            with self.subTest(name):
                self.assert_refused(len(events), events)

    def test_valid_histories_stay_consistent(self) -> None:
        self.assertEqual(check_integrity(None, [], []), (True, []))
        self.assertTrue(check_integrity(subject(1), [self.a], [recorded(1, self.a)])[0])
        self.assertTrue(check_integrity(subject(3), self.records, self.events)[0])
        # Events are ordered by revision whatever order they arrive in.
        self.assertTrue(check_integrity(subject(3), self.records, list(reversed(self.events)))[0])


if __name__ == "__main__":
    unittest.main()
