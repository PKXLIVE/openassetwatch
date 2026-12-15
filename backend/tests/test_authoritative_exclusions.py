from __future__ import annotations

import copy
import random
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from app.authoritative_exclusions import (
    EXCLUSION_KINDS,
    MAX_DURATION,
    MAX_TARGETS,
    RECORD_STATUSES,
    REQUIRED_PERMISSION,
    SCHEMA_VERSION,
    AuthorityGrant,
    ControlTest,
    Exclusion,
    ExclusionInputError,
    ExclusionRevision,
    ExclusionSubject,
    ExclusionTarget,
    evaluate_site_exclusions,
)
from app.operator_access import global_permissions, site_permissions


NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
SITE = "site-alpha"
OTHER_SITE = "site-beta"
INSTALL = "sha256:" + "1" * 64
INSTALL_NEW = "sha256:" + "2" * 64
REV_A = "sha256:" + "a" * 64
REV_B = "sha256:" + "b" * 64
REQUESTER = "opr_requester"
APPROVER = "opr_reviewer"
SECOND_APPROVER = "opr_reviewer_two"
RESPONDER = "opr_responder"
ADMIN = "opr_admin"
TESTER = "opr_tester"
REQUESTED_AT = NOW - timedelta(days=10)
APPROVED_AT = NOW - timedelta(days=9)


def grants():
    start = NOW - timedelta(days=400)
    return [
        AuthorityGrant(REQUESTER, SITE, "responder", start, None),
        AuthorityGrant(APPROVER, SITE, "reviewer", start, None),
        AuthorityGrant(SECOND_APPROVER, SITE, "reviewer", start, None),
        AuthorityGrant(RESPONDER, SITE, "responder", start, None),
        AuthorityGrant(TESTER, SITE, "reviewer", start, None),
        AuthorityGrant(ADMIN, None, "administrator", start, None),
    ]


def target(target_id="fnd_1", **updates):
    value = {
        "target_id": target_id,
        "site_id": SITE,
        "component_id": "cmp_1",
        "installation_fingerprint": INSTALL,
        "source_id": "src-a",
        "advisory_id": "ADV-1",
        "advisory_revision": REV_A,
    }
    value.update(updates)
    return ExclusionTarget(**value)


def subject(kind, **updates):
    value = {"component_id": "cmp_1", "installation_fingerprint": INSTALL}
    if kind != "out-of-scope":
        value.update(source_id="src-a", advisory_id="ADV-1", advisory_revision=REV_A)
    value.update(updates)
    return ExclusionSubject(**value)


def requested(kind="risk-acceptance", exclusion_id="exc_1", **updates):
    value = {
        "exclusion_id": exclusion_id,
        "site_id": SITE,
        "revision": 1,
        "event_type": "requested",
        "kind": kind,
        "subject": subject(kind),
        "justification": "Compensating isolation reviewed with the asset owner.",
        "evidence_references": ("CHG-1001",),
        "requester_id": REQUESTER,
        "approver_id": None,
        "approved_at": None,
        "effective_from": APPROVED_AT,
        "expires_at": NOW + timedelta(days=30),
        "control_test_id": "ctl_test_1" if kind == "tested-control" else None,
        "actor_id": REQUESTER,
        "occurred_at": REQUESTED_AT,
    }
    value.update(updates)
    return ExclusionRevision(**value)


def follow(previous, event_type, actor, at, **updates):
    value = {"revision": previous.revision + 1, "event_type": event_type, "actor_id": actor, "occurred_at": at}
    if event_type in {"approved", "renewed"}:
        value.update(approver_id=actor, approved_at=at)
    value.update(updates)
    return replace(previous, **value)


def approved_history(kind="risk-acceptance", exclusion_id="exc_1", approver=APPROVER, **updates):
    first = requested(kind, exclusion_id, **updates)
    return [first, follow(first, "approved", approver, APPROVED_AT)]


def exclusion(history, current=None):
    return Exclusion(current=current if current is not None else history[-1], history=tuple(history))


def control_test(test_id="ctl_test_1", **updates):
    value = {
        "test_id": test_id,
        "site_id": SITE,
        "control_id": "ctl-segmentation-7",
        "subject": subject("tested-control"),
        "outcome": "effective",
        "tested_at": APPROVED_AT - timedelta(days=1),
        "tested_by": TESTER,
        "evidence_reference": "TEST-REPORT-77",
    }
    value.update(updates)
    value.setdefault("recorded_at", value["tested_at"])
    return ControlTest(**value)


def evaluate(exclusions=(), targets=None, tests=(), as_of=NOW, authority=None):
    return evaluate_site_exclusions(
        SITE,
        targets if targets is not None else [target()],
        list(exclusions),
        list(tests),
        authority if authority is not None else grants(),
        as_of=as_of,
    )


def only(result):
    assert len(result["targets"]) == 1
    return result["targets"][0]


def statuses(entry):
    return {item["exclusion_id"]: item["status"] for item in entry["rejected"]}


class ContractTests(unittest.TestCase):
    def test_kinds_reuse_existing_protected_permissions_without_adding_any(self):
        self.assertEqual(EXCLUSION_KINDS, ("out-of-scope", "risk-acceptance", "tested-control"))
        self.assertEqual(REQUIRED_PERMISSION, {
            "out-of-scope": "scope.manage",
            "risk-acceptance": "findings.suppress",
            "tested-control": "exposure.manage",
        })
        for permission in REQUIRED_PERMISSION.values():
            self.assertIn(permission, site_permissions("reviewer"))
            self.assertNotIn(permission, site_permissions("responder"))
            self.assertIn(permission, global_permissions(True))

    def test_no_target_is_ever_suppressed_closed_or_remediated(self):
        history = approved_history()
        result = evaluate([exclusion(history)])
        self.assertEqual(result["schema_version"], SCHEMA_VERSION)
        self.assertEqual(result["status_label"], "EXPERIMENTAL")
        self.assertEqual(result["lifecycle_effect"], "none")
        entry = only(result)
        self.assertEqual(entry["outcome"], "risk-accepted")
        self.assertFalse(entry["counts_as_remediated"])
        self.assertNotIn("suppressed", repr(result))
        self.assertNotIn("resolved", repr(result))

    def test_inputs_are_not_mutated(self):
        history = approved_history("tested-control")
        records = [exclusion(history)]
        tests = [control_test()]
        snapshot = copy.deepcopy((records, tests))
        evaluate(records, tests=tests)
        self.assertEqual((records, tests), snapshot)


class KindTests(unittest.TestCase):
    def test_risk_acceptance_is_an_exception_inside_scope(self):
        result = evaluate([exclusion(approved_history())])
        entry = only(result)
        self.assertEqual(entry["outcome"], "risk-accepted")
        self.assertEqual(entry["primary_exclusion_id"], "exc_1")
        applied = entry["applied"][0]
        self.assertEqual(applied["kind"], "risk-acceptance")
        self.assertEqual(applied["revision"], 2)
        self.assertEqual(applied["approver_id"], APPROVER)
        self.assertEqual(applied["evidence_references"], ["CHG-1001"])
        self.assertEqual(result["totals"], {
            "gross": 1, "out_of_scope": 0, "in_scope": 1, "risk_accepted": 1,
            "control_mitigated": 0, "adjusted": 0, "conflicted": 0,
        })

    def test_out_of_scope_covers_every_advisory_on_the_exact_installation(self):
        targets = [target("fnd_1"), target("fnd_2", advisory_id="ADV-2"), target("fnd_3", component_id="cmp_2")]
        result = evaluate([exclusion(approved_history("out-of-scope"))], targets=targets)
        outcomes = {item["target_id"]: item["outcome"] for item in result["targets"]}
        self.assertEqual(outcomes, {"fnd_1": "out-of-scope", "fnd_2": "out-of-scope", "fnd_3": "counted"})
        self.assertEqual(result["totals"]["gross"], 3)
        self.assertEqual(result["totals"]["out_of_scope"], 2)
        self.assertEqual(result["totals"]["in_scope"], 1)
        self.assertEqual(result["totals"]["adjusted"], 1)

    def test_tested_control_requires_effective_reviewed_test(self):
        result = evaluate([exclusion(approved_history("tested-control"))], tests=[control_test()])
        entry = only(result)
        self.assertEqual(entry["outcome"], "control-mitigated")
        self.assertEqual(entry["applied"][0]["control_test_id"], "ctl_test_1")
        self.assertEqual(result["totals"]["control_mitigated"], 1)

    def test_kind_and_subject_granularity_must_agree(self):
        scope_with_advisory = approved_history(
            "out-of-scope", "exc_scope", subject=subject("risk-acceptance"))
        acceptance_without_advisory = approved_history(
            "risk-acceptance", "exc_accept", subject=subject("out-of-scope"))
        entry = only(evaluate([exclusion(scope_with_advisory), exclusion(acceptance_without_advisory)]))
        self.assertEqual(entry["outcome"], "counted")
        self.assertEqual(statuses(entry), {"exc_scope": "invalid-subject", "exc_accept": "invalid-subject"})

    def test_control_evidence_belongs_only_to_tested_controls(self):
        acceptance = approved_history("risk-acceptance", "exc_accept", control_test_id="ctl_test_1")
        scope = approved_history("out-of-scope", "exc_scope", control_test_id="ctl_test_1")
        no_evidence = approved_history("risk-acceptance", "exc_bare", evidence_references=())
        entry = only(evaluate([exclusion(acceptance), exclusion(scope), exclusion(no_evidence)],
                              tests=[control_test()]))
        self.assertEqual(entry["outcome"], "counted")
        self.assertEqual(statuses(entry), {
            "exc_accept": "invalid-evidence", "exc_scope": "invalid-evidence", "exc_bare": "invalid-evidence",
        })


class IntervalTests(unittest.TestCase):
    def test_pending_request_never_applies(self):
        entry = only(evaluate([exclusion([requested()])]))
        self.assertEqual(entry["outcome"], "counted")
        self.assertEqual(statuses(entry), {"exc_1": "pending-approval"})

    def test_expiry_is_the_first_instant_it_no_longer_applies(self):
        history = approved_history()
        expires = history[-1].expires_at
        self.assertEqual(only(evaluate([exclusion(history)], as_of=expires - timedelta(microseconds=1)))["outcome"],
                         "risk-accepted")
        entry = only(evaluate([exclusion(history)], as_of=expires))
        self.assertEqual(entry["outcome"], "counted")
        self.assertEqual(statuses(entry), {"exc_1": "expired"})

    def test_future_effective_start_is_not_yet_effective(self):
        history = approved_history(effective_from=NOW + timedelta(days=1))
        entry = only(evaluate([exclusion(history)]))
        self.assertEqual(statuses(entry), {"exc_1": "not-yet-effective"})

    def test_backdated_start_never_applies_before_approval(self):
        history = approved_history(effective_from=NOW - timedelta(days=60))
        before = only(evaluate([exclusion(history)], as_of=APPROVED_AT - timedelta(seconds=1)))
        self.assertEqual(before["outcome"], "counted")
        self.assertEqual(statuses(before), {"exc_1": "pending-approval"})
        after = only(evaluate([exclusion(history)], as_of=APPROVED_AT))
        self.assertEqual(after["outcome"], "risk-accepted")
        self.assertEqual(after["applied"][0]["effective_from"], APPROVED_AT.isoformat())

    def test_record_that_did_not_exist_yet_is_absent_from_historical_view(self):
        entry = only(evaluate([exclusion(approved_history())], as_of=REQUESTED_AT - timedelta(seconds=1)))
        self.assertEqual(entry["outcome"], "counted")
        self.assertEqual(entry["rejected"], [])

    def test_invalid_or_overlong_interval_is_rejected(self):
        inverted = approved_history("risk-acceptance", "exc_inverted",
                                    effective_from=NOW, expires_at=NOW - timedelta(days=1))
        overlong = approved_history("risk-acceptance", "exc_long",
                                    expires_at=APPROVED_AT + MAX_DURATION["risk-acceptance"] + timedelta(seconds=1))
        entry = only(evaluate([exclusion(inverted), exclusion(overlong)], as_of=APPROVED_AT))
        self.assertEqual(statuses(entry), {"exc_inverted": "invalid-interval", "exc_long": "invalid-interval"})

    def test_maximum_duration_is_inclusive(self):
        history = approved_history(expires_at=APPROVED_AT + MAX_DURATION["risk-acceptance"])
        self.assertEqual(only(evaluate([exclusion(history)], as_of=APPROVED_AT))["outcome"], "risk-accepted")


class RevocationAndRenewalTests(unittest.TestCase):
    def test_revocation_applies_from_its_time_and_preserves_history_view(self):
        history = approved_history()
        revoked_at = NOW - timedelta(days=2)
        history.append(follow(history[-1], "revoked", APPROVER, revoked_at))
        self.assertEqual(only(evaluate([exclusion(history)], as_of=revoked_at - timedelta(seconds=1)))["outcome"],
                         "risk-accepted")
        entry = only(evaluate([exclusion(history)]))
        self.assertEqual(entry["outcome"], "counted")
        self.assertEqual(statuses(entry), {"exc_1": "revoked"})

    def test_requester_may_withdraw_own_request(self):
        history = approved_history()
        history.append(follow(history[-1], "revoked", REQUESTER, NOW - timedelta(days=1)))
        self.assertEqual(statuses(only(evaluate([exclusion(history)]))), {"exc_1": "revoked"})

    def test_unauthorized_revocation_fails_closed(self):
        history = approved_history()
        history.append(follow(history[-1], "revoked", RESPONDER, NOW - timedelta(days=1)))
        entry = only(evaluate([exclusion(history)]))
        self.assertEqual(entry["outcome"], "counted")
        self.assertEqual(statuses(entry), {"exc_1": "unauthorized"})

    def test_independent_renewal_extends_expiry(self):
        history = approved_history(expires_at=NOW - timedelta(days=1))
        renewed_at = NOW - timedelta(days=2)
        history.append(follow(history[-1], "renewed", SECOND_APPROVER, renewed_at,
                              expires_at=NOW + timedelta(days=20)))
        entry = only(evaluate([exclusion(history)]))
        self.assertEqual(entry["outcome"], "risk-accepted")
        self.assertEqual(entry["applied"][0]["revision"], 3)
        self.assertEqual(entry["applied"][0]["approver_id"], SECOND_APPROVER)

    def test_renewal_by_requester_is_unauthorized(self):
        history = approved_history()
        history.append(follow(history[-1], "renewed", REQUESTER, NOW - timedelta(days=1)))
        self.assertEqual(statuses(only(evaluate([exclusion(history)]))), {"exc_1": "unauthorized"})

    def test_later_unauthorized_event_does_not_rewrite_earlier_history(self):
        history = approved_history()
        renewal_at = NOW - timedelta(days=1)
        history.append(follow(history[-1], "renewed", RESPONDER, renewal_at))
        earlier = only(evaluate([exclusion(history)], as_of=renewal_at - timedelta(seconds=1)))
        self.assertEqual(earlier["outcome"], "risk-accepted")
        self.assertEqual(statuses(only(evaluate([exclusion(history)]))), {"exc_1": "unauthorized"})


class AuthorityTests(unittest.TestCase):
    def assert_rejected(self, status, history, authority=None, tests=()):
        entry = only(evaluate([exclusion(history)], authority=authority, tests=tests))
        self.assertEqual(entry["outcome"], "counted")
        self.assertEqual(statuses(entry), {"exc_1": status})

    def test_self_approval_is_unauthorized(self):
        self.assert_rejected("unauthorized", approved_history(approver=REQUESTER))

    def test_self_approval_is_unauthorized_even_with_the_kind_permission(self):
        history = approved_history(requester_id=APPROVER, actor_id=APPROVER, approver=APPROVER)
        self.assert_rejected("unauthorized", history)
        renewal = approved_history(requester_id=SECOND_APPROVER, actor_id=SECOND_APPROVER)
        renewal.append(follow(renewal[-1], "renewed", SECOND_APPROVER, NOW - timedelta(days=1)))
        self.assert_rejected("unauthorized", renewal)

    def test_approver_without_kind_permission_is_unauthorized(self):
        self.assert_rejected("unauthorized", approved_history(approver=RESPONDER))

    def test_approver_role_ended_before_approval_is_unauthorized(self):
        authority = [g if g.operator_id != APPROVER else replace(g, revoked_at=APPROVED_AT) for g in grants()]
        self.assert_rejected("unauthorized", approved_history(), authority=authority)

    def test_later_loss_of_role_does_not_void_a_valid_approval(self):
        authority = [g if g.operator_id != APPROVER else replace(g, revoked_at=APPROVED_AT + timedelta(seconds=1))
                     for g in grants()]
        self.assertEqual(only(evaluate([exclusion(approved_history())], authority=authority))["outcome"],
                         "risk-accepted")

    def test_approver_role_on_another_site_is_unauthorized(self):
        authority = [g if g.operator_id != APPROVER else replace(g, site_id=OTHER_SITE) for g in grants()]
        self.assert_rejected("unauthorized", approved_history(), authority=authority)

    def test_requester_without_site_grant_is_unauthorized(self):
        authority = [g for g in grants() if g.operator_id != REQUESTER]
        self.assert_rejected("unauthorized", approved_history(), authority=authority)

    def test_administrator_may_approve(self):
        self.assertEqual(only(evaluate([exclusion(approved_history(approver=ADMIN))]))["outcome"], "risk-accepted")

    def test_control_test_by_unauthorized_tester_is_rejected(self):
        self.assert_rejected("control-test-unauthorized", approved_history("tested-control"),
                             tests=[control_test(tested_by=RESPONDER)])


class SubjectAndSiteTests(unittest.TestCase):
    def test_record_from_another_site_is_withheld_not_applied(self):
        history = approved_history(site_id=OTHER_SITE)
        result = evaluate([exclusion(history)])
        entry = only(result)
        self.assertEqual(entry["outcome"], "counted")
        self.assertEqual(entry["rejected"], [])
        self.assertEqual(result["foreign_site_records_withheld"], 1)

    def test_changed_installation_makes_exclusion_stale(self):
        entry = only(evaluate([exclusion(approved_history())],
                              targets=[target(installation_fingerprint=INSTALL_NEW)]))
        self.assertEqual(statuses(entry), {"exc_1": "stale-installation"})

    def test_changed_advisory_revision_makes_exclusion_stale(self):
        entry = only(evaluate([exclusion(approved_history())], targets=[target(advisory_revision=REV_B)]))
        self.assertEqual(statuses(entry), {"exc_1": "stale-advisory-revision"})

    def test_other_advisory_or_source_is_not_a_candidate(self):
        result = evaluate([exclusion(approved_history())],
                          targets=[target("fnd_1", advisory_id="ADV-9"), target("fnd_2", source_id="src-b")])
        for entry in result["targets"]:
            self.assertEqual(entry["outcome"], "counted")
            self.assertEqual(entry["rejected"], [])
        self.assertEqual(result["unmatched_exclusions"], ["exc_1"])


class AuditIntegrityTests(unittest.TestCase):
    def assert_status(self, status, record, tests=()):
        entry = only(evaluate([record], tests=tests))
        self.assertEqual(entry["outcome"], "counted")
        self.assertEqual(statuses(entry), {"exc_1": status})

    def test_record_that_disagrees_with_latest_event_is_rejected(self):
        history = approved_history()
        tampered = replace(history[-1], expires_at=NOW + timedelta(days=90))
        self.assert_status("integrity-mismatch", exclusion(history, current=tampered))

    def test_stale_record_revision_is_rejected(self):
        history = approved_history()
        history.append(follow(history[-1], "revoked", APPROVER, NOW - timedelta(days=1)))
        self.assert_status("integrity-mismatch", exclusion(history, current=history[1]))

    def test_missing_revision_is_invalid_history(self):
        history = approved_history()
        self.assert_status("invalid-history", exclusion([history[0], replace(history[1], revision=3)]))

    def test_approval_must_not_change_what_was_requested(self):
        history = approved_history()
        changed = replace(history[1], justification="Different text approved than requested.")
        self.assert_status("invalid-history", exclusion([history[0], changed]))

    def test_subject_and_kind_are_immutable_across_renewal(self):
        history = approved_history()
        history.append(follow(history[-1], "renewed", SECOND_APPROVER, NOW - timedelta(days=1),
                              subject=subject("risk-acceptance", advisory_id="ADV-2")))
        self.assert_status("invalid-history", exclusion(history))

    def test_no_event_may_follow_revocation(self):
        history = approved_history()
        history.append(follow(history[-1], "revoked", APPROVER, NOW - timedelta(days=3)))
        history.append(follow(history[-1], "renewed", SECOND_APPROVER, NOW - timedelta(days=2)))
        self.assert_status("invalid-history", exclusion(history))

    def test_events_must_not_go_back_in_time(self):
        history = approved_history()
        backwards = follow(history[0], "approved", APPROVER, REQUESTED_AT - timedelta(days=1))
        self.assert_status("invalid-history", exclusion([history[0], backwards]))

    def test_first_event_must_be_the_request_by_its_requester(self):
        first = requested(actor_id=APPROVER)
        self.assert_status("invalid-history", exclusion([first, follow(first, "approved", SECOND_APPROVER,
                                                                        APPROVED_AT)]))


class ControlEvidenceTests(unittest.TestCase):
    def assert_status(self, status, tests, history=None, as_of=NOW):
        history = history or approved_history("tested-control")
        entry = only(evaluate([exclusion(history)], tests=tests, as_of=as_of))
        self.assertEqual(entry["outcome"], "counted")
        self.assertEqual(statuses(entry), {"exc_1": status})
        return entry

    def test_missing_control_test(self):
        self.assert_status("control-test-missing", [])

    def test_test_of_a_different_subject(self):
        self.assert_status("control-test-mismatch", [control_test(subject=subject("tested-control",
                                                                                   advisory_id="ADV-2"))])

    def test_test_from_another_site_does_not_exist_here(self):
        # Reporting a mismatch would reveal that another site holds that identifier.
        self.assert_status("control-test-missing", [control_test(site_id=OTHER_SITE)])
        foreign_failure = control_test("ctl_test_2", site_id=OTHER_SITE, outcome="ineffective")
        entry = only(evaluate([exclusion(approved_history("tested-control"))],
                              tests=[control_test(), foreign_failure]))
        self.assertEqual(entry["outcome"], "control-mitigated")

    def test_ineffective_or_inconclusive_test(self):
        self.assert_status("control-test-not-effective", [control_test(outcome="ineffective")])
        self.assert_status("control-test-not-effective", [control_test(outcome="inconclusive")])

    def test_test_recorded_after_approval_was_never_reviewed(self):
        self.assert_status("control-test-not-reviewed", [control_test(tested_at=APPROVED_AT + timedelta(seconds=1))])

    def test_stale_test(self):
        from app.authoritative_exclusions import CONTROL_TEST_MAX_AGE
        tested_at = APPROVED_AT - timedelta(days=1)
        # Long enough that the record is still inside its interval when the test ages out.
        history = approved_history("tested-control", expires_at=APPROVED_AT + MAX_DURATION["tested-control"])
        self.assertEqual(only(evaluate([exclusion(history)], tests=[control_test()],
                                       as_of=tested_at + CONTROL_TEST_MAX_AGE - timedelta(seconds=1)))["outcome"],
                         "control-mitigated")
        self.assert_status("control-test-stale", [control_test()], history=history,
                           as_of=tested_at + CONTROL_TEST_MAX_AGE)

    def test_later_failed_test_of_same_control_contradicts(self):
        later = control_test("ctl_test_2", outcome="ineffective", tested_at=NOW - timedelta(days=1))
        entry = self.assert_status("control-contradicted", [control_test(), later])
        self.assertIn("control-contradicted", entry["conflicts"])
        not_yet = only(evaluate([exclusion(approved_history("tested-control"))],
                                tests=[control_test(), later], as_of=NOW - timedelta(days=2)))
        self.assertEqual(not_yet["outcome"], "control-mitigated")


class ConflictTests(unittest.TestCase):
    def test_scope_and_exception_together_fail_closed(self):
        result = evaluate([exclusion(approved_history("out-of-scope", "exc_scope")),
                           exclusion(approved_history("risk-acceptance", "exc_accept"))])
        entry = only(result)
        self.assertEqual(entry["outcome"], "conflict")
        self.assertIsNone(entry["primary_exclusion_id"])
        self.assertEqual(entry["conflicts"], ["scope-and-exception"])
        self.assertEqual(sorted(item["exclusion_id"] for item in entry["applied"]), ["exc_accept", "exc_scope"])
        self.assertEqual(result["totals"]["adjusted"], 1)
        self.assertEqual(result["totals"]["conflicted"], 1)

    def test_overlapping_same_kind_is_counted_once_with_deterministic_primary(self):
        late = approved_history("risk-acceptance", "exc_a", effective_from=APPROVED_AT + timedelta(hours=1))
        early = approved_history("risk-acceptance", "exc_b")
        result = evaluate([exclusion(late), exclusion(early)])
        entry = only(result)
        self.assertEqual(entry["outcome"], "risk-accepted")
        self.assertEqual(entry["primary_exclusion_id"], "exc_b")
        self.assertEqual(entry["conflicts"], ["overlapping-authority"])
        self.assertEqual(result["totals"]["risk_accepted"], 1)

    def test_tested_control_takes_precedence_over_risk_acceptance(self):
        entry = only(evaluate([exclusion(approved_history("risk-acceptance", "exc_accept")),
                               exclusion(approved_history("tested-control", "exc_control"))],
                              tests=[control_test()]))
        self.assertEqual(entry["outcome"], "control-mitigated")
        self.assertEqual(entry["primary_exclusion_id"], "exc_control")
        self.assertEqual(entry["conflicts"], [])
        self.assertEqual(len(entry["applied"]), 2)


class TotalsTests(unittest.TestCase):
    def scenario(self):
        targets = [target(f"fnd_{i}", component_id=f"cmp_{i % 4}", advisory_id=f"ADV-{i % 3}") for i in range(12)]
        records = [
            exclusion(approved_history("out-of-scope", "exc_scope", subject=subject("out-of-scope",
                                                                                    component_id="cmp_0"))),
            exclusion(approved_history("risk-acceptance", "exc_accept", subject=subject(
                "risk-acceptance", component_id="cmp_1", advisory_id="ADV-1"))),
            exclusion(approved_history("tested-control", "exc_control", subject=subject(
                "tested-control", component_id="cmp_2", advisory_id="ADV-2"))),
            exclusion(approved_history("risk-acceptance", "exc_expired", expires_at=NOW, subject=subject(
                "risk-acceptance", component_id="cmp_3", advisory_id="ADV-0"))),
        ]
        tests = [control_test(subject=subject("tested-control", component_id="cmp_2", advisory_id="ADV-2"))]
        return targets, records, tests

    def test_totals_reconcile_and_reasons_are_kept(self):
        targets, records, tests = self.scenario()
        result = evaluate(records, targets=targets, tests=tests)
        totals = result["totals"]
        self.assertEqual(totals["gross"], 12)
        self.assertEqual(totals["gross"], totals["out_of_scope"] + totals["in_scope"])
        self.assertEqual(totals["in_scope"], totals["risk_accepted"] + totals["control_mitigated"] + totals["adjusted"])
        self.assertEqual(totals["out_of_scope"], 3)
        self.assertEqual(totals["risk_accepted"], 1)
        self.assertEqual(totals["control_mitigated"], 1)
        self.assertEqual(result["rejected_by_status"], {"expired": 1})
        self.assertTrue(result["reconciled"])
        counted = sum(1 for item in result["targets"] if item["outcome"] in {"counted", "conflict"})
        self.assertEqual(counted, totals["adjusted"])

    def test_result_is_independent_of_input_order(self):
        targets, records, tests = self.scenario()
        expected = evaluate(records, targets=targets, tests=tests)
        shuffler = random.Random(230)
        for _ in range(5):
            shuffled = [list(items) for items in (targets, records, tests)]
            for items in shuffled:
                shuffler.shuffle(items)
            authority = grants()
            shuffler.shuffle(authority)
            self.assertEqual(evaluate(shuffled[1], targets=shuffled[0], tests=shuffled[2], authority=authority),
                             expected)

    def test_every_status_is_declared(self):
        self.assertEqual(len(RECORD_STATUSES), len(set(RECORD_STATUSES)))
        self.assertIn("effective", RECORD_STATUSES)


class MalformedInputTests(unittest.TestCase):
    def test_naive_times_are_refused(self):
        with self.assertRaises(ExclusionInputError):
            requested(occurred_at=REQUESTED_AT.replace(tzinfo=None))
        with self.assertRaises(ExclusionInputError):
            evaluate([], as_of=NOW.replace(tzinfo=None))

    def test_partial_advisory_subject_is_refused(self):
        with self.assertRaises(ExclusionInputError):
            ExclusionSubject("cmp_1", INSTALL, source_id="src-a")

    def test_bad_fingerprint_kind_role_and_event_are_refused(self):
        with self.assertRaises(ExclusionInputError):
            ExclusionSubject("cmp_1", "not-a-digest")
        with self.assertRaises(ExclusionInputError):
            requested(kind="waiver")
        with self.assertRaises(ExclusionInputError):
            requested(event_type="closed")
        with self.assertRaises(ExclusionInputError):
            AuthorityGrant(APPROVER, SITE, "owner", NOW, None)
        with self.assertRaises(ExclusionInputError):
            AuthorityGrant(ADMIN, SITE, "administrator", NOW, None)

    def test_duplicate_identifiers_are_refused(self):
        history = approved_history()
        with self.assertRaises(ExclusionInputError):
            evaluate([exclusion(history), exclusion(history)])
        with self.assertRaises(ExclusionInputError):
            evaluate([], targets=[target("fnd_1"), target("fnd_1")])
        with self.assertRaises(ExclusionInputError):
            evaluate([], tests=[control_test(), control_test()])

    def test_targets_must_belong_to_the_evaluated_site(self):
        with self.assertRaises(ExclusionInputError):
            evaluate([], targets=[target(site_id=OTHER_SITE)])

    def test_history_must_describe_one_exclusion(self):
        first = requested()
        foreign = replace(follow(first, "approved", APPROVER, APPROVED_AT), exclusion_id="exc_2")
        with self.assertRaises(ExclusionInputError):
            Exclusion(current=foreign, history=(first, foreign))
        with self.assertRaises(ExclusionInputError):
            Exclusion(current=first, history=())

    def test_input_size_is_bounded(self):
        with self.assertRaises(ExclusionInputError):
            evaluate([], targets=[target(f"fnd_{i}") for i in range(MAX_TARGETS + 1)])

    def test_unbounded_text_is_refused(self):
        with self.assertRaises(ExclusionInputError):
            requested(justification="x" * 2001)
        with self.assertRaises(ExclusionInputError):
            requested(justification="line\x00break")


RENEWED_AT = NOW - timedelta(days=2)
EARLIER = RENEWED_AT - timedelta(microseconds=1)


def renewed(history, **updates):
    return [*history, follow(history[-1], "renewed", SECOND_APPROVER, RENEWED_AT, **updates)]


class CutoffPrefixTests(unittest.TestCase):
    """Only the history prefix and snapshot visible at the cutoff decide a historical view."""

    def assert_earlier_unchanged(self, history, later_status=None, tests=(), outcome="risk-accepted"):
        earlier = only(evaluate([exclusion(history)], tests=tests, as_of=EARLIER))
        self.assertEqual(earlier["outcome"], outcome)
        self.assertEqual(earlier["rejected"], [])
        self.assertEqual(earlier["applied"][0]["revision"], 2)
        if later_status is not None:
            later = only(evaluate([exclusion(history)], tests=tests))
            self.assertEqual(later["outcome"], "counted")
            self.assertEqual(statuses(later), {"exc_1": later_status})
        return earlier

    def test_future_renewal_removing_evidence_cannot_void_earlier_approval(self):
        self.assert_earlier_unchanged(renewed(approved_history(), evidence_references=()), "invalid-evidence")

    def test_future_renewal_adding_invalid_evidence_cannot_void_earlier_approval(self):
        self.assert_earlier_unchanged(renewed(approved_history(), control_test_id="ctl_test_1"), "invalid-evidence")

    def test_future_renewal_adding_evidence_is_not_shown_before_it(self):
        history = renewed(approved_history(), evidence_references=("CHG-1001", "CHG-2002"))
        earlier = self.assert_earlier_unchanged(history)
        self.assertEqual(earlier["applied"][0]["evidence_references"], ["CHG-1001"])
        later = only(evaluate([exclusion(history)]))
        self.assertEqual(later["applied"][0]["evidence_references"], ["CHG-1001", "CHG-2002"])

    def test_future_overlong_renewal_cannot_void_earlier_approval(self):
        history = renewed(approved_history(), expires_at=RENEWED_AT + MAX_DURATION["risk-acceptance"]
                          + timedelta(seconds=1))
        self.assert_earlier_unchanged(history, "invalid-interval")

    def test_future_corrupt_event_cannot_void_earlier_approval(self):
        history = renewed(approved_history(), justification="Rewritten after the fact.")
        self.assert_earlier_unchanged(history, "invalid-history")

    def test_future_corrupt_control_reference_cannot_void_earlier_mitigation(self):
        history = renewed(approved_history("tested-control"), control_test_id="ctl_missing")
        self.assert_earlier_unchanged(history, "control-test-missing", tests=[control_test()],
                                      outcome="control-mitigated")

    def test_tampered_current_record_cannot_void_earlier_approval(self):
        history = renewed(approved_history())
        tampered = replace(history[-1], expires_at=NOW + timedelta(days=170))
        record = exclusion(history, current=tampered)
        self.assertEqual(only(evaluate([record], as_of=EARLIER))["outcome"], "risk-accepted")
        self.assertEqual(statuses(only(evaluate([record]))), {"exc_1": "integrity-mismatch"})

    def test_future_subject_granularity_change_cannot_void_earlier_approval(self):
        self.assert_earlier_unchanged(renewed(approved_history(), subject=subject("out-of-scope")), "invalid-history")

    def test_approval_without_evidence_is_not_cured_by_later_renewal(self):
        history = renewed(approved_history(evidence_references=()), evidence_references=("CHG-1001",))
        entry = only(evaluate([exclusion(history)]))
        self.assertEqual(entry["outcome"], "counted")
        self.assertEqual(statuses(entry), {"exc_1": "invalid-evidence"})

    def test_tampered_current_record_naming_another_target_is_audited_there(self):
        history = approved_history()
        tampered = replace(history[-1], subject=subject("risk-acceptance", component_id="cmp_2"))
        result = evaluate([exclusion(history, current=tampered)],
                          targets=[target("fnd_1"), target("fnd_2", component_id="cmp_2")])
        for entry in result["targets"]:
            self.assertEqual(statuses(entry), {"exc_1": "integrity-mismatch"})

    def test_current_record_at_another_site_is_wrong_site_once_visible(self):
        history = approved_history()
        moved = replace(history[-1], site_id=OTHER_SITE)
        result = evaluate([exclusion(history, current=moved)])
        self.assertEqual(statuses(only(result)), {"exc_1": "wrong-site"})
        self.assertEqual(result["foreign_site_records_withheld"], 0)
        self.assertNotIn(OTHER_SITE, repr(result))

    def test_record_without_a_visible_event_is_not_unmatched(self):
        result = evaluate([exclusion(approved_history())], targets=[target(component_id="cmp_9")],
                          as_of=REQUESTED_AT - timedelta(seconds=1))
        self.assertEqual(result["unmatched_exclusions"], [])
        later = evaluate([exclusion(approved_history())], targets=[target(component_id="cmp_9")])
        self.assertEqual(later["unmatched_exclusions"], ["exc_1"])

    def test_event_at_the_cutoff_is_visible(self):
        history = renewed(approved_history(), expires_at=NOW + timedelta(days=40))
        at = only(evaluate([exclusion(history)], as_of=RENEWED_AT))
        self.assertEqual(at["applied"][0]["revision"], 3)
        self.assertEqual(only(evaluate([exclusion(history)], as_of=EARLIER))["applied"][0]["revision"], 2)

    def test_simultaneous_events_resolve_by_revision(self):
        first = requested()
        approval = follow(first, "approved", APPROVER, APPROVED_AT)
        renewal = follow(approval, "renewed", SECOND_APPROVER, APPROVED_AT, expires_at=NOW + timedelta(days=40))
        entry = only(evaluate([exclusion([first, approval, renewal])], as_of=APPROVED_AT))
        self.assertEqual(entry["applied"][0]["revision"], 3)
        self.assertEqual(entry["applied"][0]["approver_id"], SECOND_APPROVER)

    def test_future_subject_rewrite_does_not_reach_another_target_earlier(self):
        history = renewed(approved_history(), subject=subject("risk-acceptance", component_id="cmp_2"))
        targets = [target("fnd_1"), target("fnd_2", component_id="cmp_2")]
        earlier = {item["target_id"]: item for item in evaluate([exclusion(history)], targets=targets,
                                                                 as_of=EARLIER)["targets"]}
        self.assertEqual(earlier["fnd_1"]["outcome"], "risk-accepted")
        self.assertEqual(earlier["fnd_2"]["outcome"], "counted")
        self.assertEqual(earlier["fnd_2"]["rejected"], [])
        later = {item["target_id"]: item for item in evaluate([exclusion(history)], targets=targets)["targets"]}
        self.assertEqual(statuses(later["fnd_1"]), {"exc_1": "invalid-history"})
        self.assertEqual(statuses(later["fnd_2"]), {"exc_1": "invalid-history"})


class ControlReviewProofTests(unittest.TestCase):
    def outcome(self, tests, history=None, as_of=NOW):
        return only(evaluate([exclusion(history or approved_history("tested-control"))], tests=tests, as_of=as_of))

    def test_backdated_test_recorded_after_approval_was_never_reviewed(self):
        entry = self.outcome([control_test(recorded_at=APPROVED_AT + timedelta(seconds=1))])
        self.assertEqual(statuses(entry), {"exc_1": "control-test-not-reviewed"})

    def test_test_recorded_at_the_approval_instant_is_not_proof_of_review(self):
        entry = self.outcome([control_test(recorded_at=APPROVED_AT)])
        self.assertEqual(entry["outcome"], "counted")
        self.assertEqual(statuses(entry), {"exc_1": "control-test-not-reviewed"})
        entry = self.outcome([control_test(tested_at=APPROVED_AT)])
        self.assertEqual(statuses(entry), {"exc_1": "control-test-not-reviewed"})

    def test_test_recorded_strictly_before_approval_is_reviewed(self):
        entry = self.outcome([control_test(recorded_at=APPROVED_AT - timedelta(microseconds=1))])
        self.assertEqual(entry["outcome"], "control-mitigated")

    def test_test_not_yet_recorded_is_missing_from_historical_view(self):
        test = control_test(recorded_at=NOW - timedelta(days=1))
        entry = self.outcome([test], as_of=NOW - timedelta(days=2))
        self.assertEqual(statuses(entry), {"exc_1": "control-test-missing"})

    def test_renewal_must_reference_a_test_recorded_before_the_renewal(self):
        history = renewed(approved_history("tested-control"), control_test_id="ctl_test_2")
        late = control_test("ctl_test_2", tested_at=RENEWED_AT - timedelta(days=1), recorded_at=RENEWED_AT)
        tests = [control_test(), late]
        self.assertEqual(statuses(self.outcome(tests, history)), {"exc_1": "control-test-not-reviewed"})
        self.assertEqual(self.outcome(tests, history, as_of=EARLIER)["outcome"], "control-mitigated")

    def test_recording_cannot_precede_testing(self):
        with self.assertRaises(ExclusionInputError):
            control_test(recorded_at=APPROVED_AT - timedelta(days=2))
        with self.assertRaises(ExclusionInputError):
            control_test(recorded_at=(APPROVED_AT - timedelta(days=1)).replace(tzinfo=None))


class SimultaneousControlTestTests(unittest.TestCase):
    def assert_contradicted(self, tests):
        result = evaluate([exclusion(approved_history("tested-control"))], tests=tests)
        entry = only(result)
        self.assertEqual(entry["outcome"], "counted")
        self.assertEqual(statuses(entry), {"exc_1": "control-contradicted"})
        self.assertIn("control-contradicted", entry["conflicts"])
        self.assertEqual(result["totals"]["control_mitigated"], 0)
        self.assertEqual(result["totals"]["adjusted"], 1)
        return result

    def test_simultaneous_ineffective_test_is_never_mitigation_in_either_order(self):
        tied = control_test("ctl_test_0", outcome="ineffective")
        first = self.assert_contradicted([control_test(), tied])
        self.assertEqual(self.assert_contradicted([tied, control_test()]), first)
        renamed = control_test("ctl_test_9", outcome="ineffective")
        self.assert_contradicted([renamed, control_test()])
        self.assert_contradicted([control_test(), renamed])

    def test_simultaneous_inconclusive_test_is_never_mitigation(self):
        self.assert_contradicted([control_test(), control_test("ctl_test_2", outcome="inconclusive")])

    def test_simultaneous_effective_tests_do_not_contradict(self):
        entry = only(evaluate([exclusion(approved_history("tested-control"))],
                              tests=[control_test(), control_test("ctl_test_2")]))
        self.assertEqual(entry["outcome"], "control-mitigated")

    def test_earlier_failure_superseded_by_the_reviewed_test_does_not_contradict(self):
        earlier = control_test("ctl_test_0", outcome="ineffective", tested_at=APPROVED_AT - timedelta(days=3))
        entry = only(evaluate([exclusion(approved_history("tested-control"))], tests=[earlier, control_test()]))
        self.assertEqual(entry["outcome"], "control-mitigated")

    def test_contradiction_not_yet_recorded_is_not_visible(self):
        late = control_test("ctl_test_2", outcome="ineffective", recorded_at=NOW - timedelta(days=1))
        records = [exclusion(approved_history("tested-control"))]
        self.assertEqual(only(evaluate(records, tests=[control_test(), late], as_of=NOW - timedelta(days=2)))[
            "outcome"], "control-mitigated")
        self.assertEqual(statuses(only(evaluate(records, tests=[control_test(), late]))),
                         {"exc_1": "control-contradicted"})


class CrossSitePrivacyTests(unittest.TestCase):
    def foreign(self, exclusion_id="exc_foreign", kind="risk-acceptance", **updates):
        return exclusion(approved_history(kind, exclusion_id, site_id=OTHER_SITE, **updates))

    def test_foreign_identifiers_never_appear_in_operator_results(self):
        matching = self.foreign()
        unrelated = self.foreign("exc_foreign_other", subject=subject("risk-acceptance", component_id="cmp_9"))
        local = exclusion(approved_history())
        result = evaluate([matching, unrelated, local],
                          targets=[target("fnd_1"), target("fnd_2", component_id="cmp_5")])
        text = repr(result)
        self.assertNotIn("exc_foreign", text)
        self.assertNotIn(OTHER_SITE, text)
        self.assertEqual(result["unmatched_exclusions"], [])
        self.assertEqual(result["foreign_site_records_withheld"], 2)
        outcomes = {item["target_id"]: item["outcome"] for item in result["targets"]}
        self.assertEqual(outcomes, {"fnd_1": "risk-accepted", "fnd_2": "counted"})
        self.assertEqual(result["totals"]["gross"], 2)
        self.assertTrue(result["reconciled"])

    def test_foreign_record_does_not_create_overlap_or_conflict(self):
        result = evaluate([exclusion(approved_history()), self.foreign(kind="out-of-scope",
                                                                       subject=subject("out-of-scope"))])
        entry = only(result)
        self.assertEqual(entry["outcome"], "risk-accepted")
        self.assertEqual(entry["conflicts"], [])

    def test_foreign_record_not_yet_visible_is_not_counted(self):
        result = evaluate([self.foreign()], as_of=REQUESTED_AT - timedelta(seconds=1))
        self.assertEqual(result["foreign_site_records_withheld"], 0)

    def test_result_is_identical_in_both_orders(self):
        records = [self.foreign(), exclusion(approved_history()), self.foreign("exc_foreign_2")]
        forward = evaluate(records)
        self.assertEqual(evaluate(list(reversed(records))), forward)
        self.assertEqual(forward["foreign_site_records_withheld"], 2)

    def test_local_record_later_moved_to_another_site_stays_auditable(self):
        history = renewed(approved_history(), site_id=OTHER_SITE)
        self.assertEqual(only(evaluate([exclusion(history)], as_of=EARLIER))["outcome"], "risk-accepted")
        result = evaluate([exclusion(history)])
        entry = only(result)
        self.assertEqual(entry["outcome"], "counted")
        self.assertEqual(statuses(entry), {"exc_1": "wrong-site"})
        self.assertNotIn(OTHER_SITE, repr(result))
        self.assertEqual(result["foreign_site_records_withheld"], 0)


if __name__ == "__main__":
    unittest.main()
