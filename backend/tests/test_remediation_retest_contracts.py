"""Ungated contract tests for the remediation retest queue (EXPERIMENTAL).

The queue coordinates requests for fresh evidence about one finding. It never
runs a check, never contacts a target, and never changes finding or work
state. These tests pin the pure contract: request shapes, the state machine,
retry backoff, and which reviewed outcomes an observation may support.
"""

from __future__ import annotations

import re
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from pydantic import ValidationError

from app import remediation_retest_contracts as c


NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)
FINDING = "fnd_" + "a" * 32
CLAIM = "c" * 32


def create(**overrides):
    body = dict(finding_id=FINDING, idempotency_key="key-00000001", method="manual-check",
                expected_finding_status="active", expected_finding_updated_at=NOW.isoformat())
    body.update(overrides)
    return c.RetestCreate.model_validate(body)


class RequestShapes(unittest.TestCase):
    def test_create_accepts_a_minimal_bounded_request(self):
        request = create()
        self.assertEqual(request.max_attempts, c.DEFAULT_MAX_ATTEMPTS)
        self.assertIsNone(request.note)

    def test_create_refuses_unknown_fields_and_actor_injection(self):
        for extra in ({"actor": "someone"}, {"site_id": "site-b"}, {"state": "reviewed"}, {"command": "nmap"}):
            with self.subTest(extra=extra), self.assertRaises(ValidationError):
                create(**extra)

    def test_create_refuses_active_or_unknown_methods(self):
        for method in ("active-probe", "scan", "template", "exploit", "", "MANUAL-CHECK"):
            with self.subTest(method=method), self.assertRaises(ValidationError):
                create(method=method)
        self.assertEqual(set(c.RETEST_METHODS), {"manual-check", "collection-review"})

    def test_bounds(self):
        for field, value in (("max_attempts", 0), ("max_attempts", c.MAX_ATTEMPTS_LIMIT + 1), ("max_attempts", "3"),
                             ("idempotency_key", "short"), ("idempotency_key", "x" * 65),
                             ("idempotency_key", "has space1"), ("finding_id", "fnd_bad"),
                             ("note", "x" * 1001), ("note", "bell\x07"), ("expected_finding_status", "open")):
            with self.subTest(field=field, value=value), self.assertRaises(ValidationError):
                create(**{field: value})

    def test_claim_tokens_are_high_entropy_and_lease_is_bounded(self):
        c.RetestClaim.model_validate({"claim_id": CLAIM, "lease_seconds": 60})
        for claim_id in ("c" * 31, "C" * 32, "g" * 32, "c" * 65):
            with self.subTest(claim_id=claim_id), self.assertRaises(ValidationError):
                c.RetestClaim.model_validate({"claim_id": claim_id, "lease_seconds": 60})
        for lease in (c.MIN_LEASE_SECONDS - 1, c.MAX_LEASE_SECONDS + 1, True):
            with self.subTest(lease=lease), self.assertRaises(ValidationError):
                c.RetestClaim.model_validate({"claim_id": CLAIM, "lease_seconds": lease})

    def test_result_requires_explicit_evidence(self):
        evidence = {"method": "manual-check", "observed_at": NOW.isoformat(), "summary": "Version 2.49.1 shown in console",
                    "references": ["CHG-1042"]}
        c.RetestResult.model_validate({"claim_id": CLAIM, "observation": "condition-absent", "evidence": evidence})
        with self.assertRaises(ValidationError):
            c.RetestResult.model_validate({"claim_id": CLAIM, "observation": "condition-absent"})
        for bad in ({"summary": ""}, {"references": ["https://evil.example/x"]}, {"references": ["a"] * 11},
                    {"method": "active-probe"}, {"observed_at": "yesterday"}, {"script": "rm -rf /"}):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                c.RetestResult.model_validate({"claim_id": CLAIM, "observation": "condition-absent",
                                               "evidence": {**evidence, **bad}})
        with self.assertRaises(ValidationError):
            c.RetestResult.model_validate({"claim_id": CLAIM, "observation": "fixed", "evidence": evidence})

    def test_failure_codes_are_an_allowlist(self):
        c.RetestFailure.model_validate({"claim_id": CLAIM, "error_code": "target-unavailable", "retryable": True})
        for code in ("Target", "x" * 41, "has space", ""):
            with self.subTest(code=code), self.assertRaises(ValidationError):
                c.RetestFailure.model_validate({"claim_id": CLAIM, "error_code": code, "retryable": True})

    def test_review_outcomes_are_controlled(self):
        c.RetestReview.model_validate({"expected_revision": 4, "outcome": "unknown", "note": "Could not confirm"})
        for outcome in ("resolved", "close", "fixed", "confirmed_fixed"):
            with self.subTest(outcome=outcome), self.assertRaises(ValidationError):
                c.RetestReview.model_validate({"expected_revision": 4, "outcome": outcome, "note": "n"})
        with self.assertRaises(ValidationError):
            c.RetestReview.model_validate({"expected_revision": 4, "outcome": "unknown"})


class StateMachine(unittest.TestCase):
    def test_terminal_states_have_no_exits(self):
        for state in c.TERMINAL_STATES:
            self.assertEqual(c.STATE_TRANSITIONS[state], frozenset())
        self.assertEqual(set(c.STATE_TRANSITIONS), set(c.RETEST_STATES))

    def test_only_the_documented_paths_exist(self):
        self.assertEqual(c.STATE_TRANSITIONS["queued"], frozenset({"claimed", "cancelled", "superseded"}))
        self.assertEqual(c.STATE_TRANSITIONS["claimed"],
                         frozenset({"queued", "submitted", "exhausted", "cancelled", "superseded"}))
        self.assertEqual(c.STATE_TRANSITIONS["submitted"], frozenset({"reviewed", "cancelled"}))
        self.assertEqual(set(c.ACTIVE_STATES), {"queued", "claimed", "submitted"})

    def test_outcome_must_match_observation(self):
        allowed = {(o, r) for o in c.OBSERVATIONS for r in c.REVIEW_OUTCOMES if c.outcome_supported(o, r)}
        self.assertEqual(allowed, {
            ("condition-absent", "confirmed-remediated"), ("condition-absent", "unknown"),
            ("condition-present", "not-remediated"), ("condition-present", "unknown"),
            ("inconclusive", "unknown"),
        })

    def test_outcome_is_unknown_when_the_finding_was_observed_after_the_evidence(self):
        self.assertFalse(c.outcome_supported("condition-absent", "confirmed-remediated", finding_seen_after_evidence=True))
        self.assertTrue(c.outcome_supported("condition-absent", "unknown", finding_seen_after_evidence=True))
        self.assertTrue(c.outcome_supported("condition-present", "not-remediated", finding_seen_after_evidence=True))


class Backoff(unittest.TestCase):
    def test_backoff_is_exponential_and_capped(self):
        delays = [c.retry_delay(attempt) for attempt in range(1, 12)]
        self.assertEqual(delays[0], timedelta(seconds=c.RETRY_BASE_SECONDS))
        self.assertEqual(delays[1], timedelta(seconds=2 * c.RETRY_BASE_SECONDS))
        self.assertTrue(all(d <= timedelta(seconds=c.RETRY_CAP_SECONDS) for d in delays))
        self.assertEqual(delays[-1], timedelta(seconds=c.RETRY_CAP_SECONDS))
        self.assertEqual(delays, sorted(delays))

    def test_attempt_bounds(self):
        for attempt in (0, -1, c.MAX_ATTEMPTS_LIMIT + 50):
            self.assertLessEqual(c.retry_delay(attempt), timedelta(seconds=c.RETRY_CAP_SECONDS))
            self.assertGreaterEqual(c.retry_delay(attempt), timedelta(seconds=c.RETRY_BASE_SECONDS))


class Fingerprints(unittest.TestCase):
    def test_request_fingerprint_is_stable_and_body_sensitive(self):
        a = c.request_fingerprint(create().model_dump(mode="json"))
        self.assertRegex(a, r"^[0-9a-f]{64}$")
        self.assertEqual(a, c.request_fingerprint(create().model_dump(mode="json")))
        self.assertNotEqual(a, c.request_fingerprint(create(max_attempts=2).model_dump(mode="json")))
        self.assertNotEqual(a, c.request_fingerprint(create(note="x").model_dump(mode="json")))


class Boundary(unittest.TestCase):
    ROOT = Path(__file__).resolve().parents[1] / "app"

    def lane_sources(self):
        paths = [*sorted(self.ROOT.glob("remediation_retest*")),
                 self.ROOT / "migration_sql" / "0022_remediation_retests.sql"]
        return {p.name: p.read_text(encoding="utf-8") for p in paths}

    def test_lane_never_imports_transport_process_or_ai_code(self):
        sources = self.lane_sources()
        self.assertTrue({"remediation_retest_contracts.py", "remediation_retest_store.py",
                         "remediation_retest_api.py", "0022_remediation_retests.sql"} <= set(sources))
        forbidden = re.compile(r"(?m)^\s*(import|from)\s+\.?(subprocess|socket|requests|httpx|urllib|paramiko|"
                               r"ai_advisor|local_ai|local_ai_transport|advisory_transport)\b|"
                               r"\b(os\.system|os\.popen|asyncio\.open_connection|create_subprocess)\b")
        for name, source in sources.items():
            if name.endswith(".py"):
                self.assertIsNone(forbidden.search(source), name)

    def test_lane_never_writes_findings_or_work_state(self):
        writes = re.compile(r"(?is)\b(update|insert\s+into|delete\s+from)\s+(findings|finding_work_items|"
                            r"finding_work_events|finding_evidence|finding_resolution_evidence)\b")
        for name, source in self.lane_sources().items():
            self.assertIsNone(writes.search(source), name)

    def test_migration_is_packaged_and_discovered_exactly_once(self):
        from app.schema_migrations import MIGRATION_DIRECTORY, discover_migrations
        self.assertEqual([p.name for p in MIGRATION_DIRECTORY.iterdir() if "retest" in p.name],
                         ["0022_remediation_retests.sql"])
        self.assertEqual([m.version for m in discover_migrations() if m.name == "remediation_retests"], [22])
        sql = (MIGRATION_DIRECTORY / "0022_remediation_retests.sql").read_text(encoding="utf-8")
        self.assertIn("REFERENCES findings(finding_id, site_id) ON DELETE CASCADE", sql)
        self.assertIn("WHERE state IN ('queued', 'claimed', 'submitted')", sql)
        self.assertNotRegex(sql, r"(?i)\b(drop\s+(table|schema|database|index)|truncate|alter\s+table)\b")


if __name__ == "__main__":
    unittest.main()
