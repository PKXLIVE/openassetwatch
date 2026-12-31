"""Database-free tests for reviewed false-positive suppression contracts.

``StaleRevisionTests`` drives the store's write path over a synthetic connection to pin the order of its
guards: site scope, then replay, then the revision check, before anything is bound or written. The
integration tests check the migration against the canonical migration contract and drive the
product application object (middleware included) for refusals that never reach the database. The gated
PostgreSQL behaviour is in ``test_suppression_review_postgres``.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import json
import re
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from fastapi import Request
from pydantic import ValidationError

from app import suppression_review_contracts as c
from app import suppression_review_store as store

APP = Path(__file__).resolve().parents[1] / "app"
NOW = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
FINDING = "fnd_" + "a" * 32
SUBJECT = {"site_id": "site-a", "finding_id": FINDING, "dedupe_key": "fdk_" + "a" * 64, "rule_id": "rule-x",
           "rule_version": 1, "subject_type": "asset", "asset_id": "asset-a1", "sensor_id": None,
           "reopen_count": 0, "severity": "high"}
CITATION = {"evidence_ref": "ev-1", "evidence_type": "observation", "source": "collector"}


def proposal(**changes):
    body = {"finding_id": FINDING, "expected_subject_digest": "sha256:" + "0" * 64, "expected_revision": 0,
            "rationale": "The detector misreads the vendor build string on this appliance.",
            "owner_id": "opr_" + "1" * 32, "review_by": "2027-01-16T00:00:00Z",
            "expires_at": "2027-03-16T00:00:00Z", "citations": [CITATION]}
    body.update(changes)
    return body


class SubjectDigestTests(unittest.TestCase):
    def test_the_digest_is_deterministic_and_prefixed(self) -> None:
        first = c.subject_digest(SUBJECT)
        self.assertRegex(first, r"^sha256:[0-9a-f]{64}$")
        self.assertEqual(first, c.subject_digest(dict(reversed(list(SUBJECT.items())))))

    def test_every_material_field_changes_the_digest(self) -> None:
        base = c.subject_digest(SUBJECT)
        for field, value in [("site_id", "site-b"), ("finding_id", "fnd_" + "b" * 32), ("dedupe_key", "fdk_x"),
                             ("rule_id", "rule-y"), ("rule_version", 2), ("subject_type", "site"),
                             ("asset_id", "asset-a2"), ("sensor_id", "sensor-1"), ("reopen_count", 1),
                             ("severity", "critical")]:
            self.assertNotEqual(c.subject_digest({**SUBJECT, field: value}), base, field)

    def test_volatile_fields_do_not_change_the_digest(self) -> None:
        noisy = {**SUBJECT, "status": "acknowledged", "last_seen_at": NOW, "confidence": 0.1, "title": "other"}
        self.assertEqual(c.subject_digest(noisy), c.subject_digest(SUBJECT))


class DeriveStatusTests(unittest.TestCase):
    def derive(self, state="approved", *, expires=timedelta(days=30), review=timedelta(days=10),
               digest="d", current="d", citations=True, content=True):
        return c.derive_status(state, expires_at=NOW + expires, review_by=NOW + review, now=NOW,
                               record_digest=digest, current_digest=current, citations_present=citations,
                               citations_current=content)

    def test_an_approved_current_record_is_effective(self) -> None:
        self.assertEqual(self.derive(), {"status": "effective", "reason": None, "review_overdue": False})

    def test_a_proposed_record_is_never_effective(self) -> None:
        self.assertEqual(self.derive("proposed")["status"], "proposed")

    def test_closed_states_are_final_whatever_the_subject(self) -> None:
        for state in ("rejected", "revoked", "superseded"):
            self.assertEqual(self.derive(state, current=None, expires=-timedelta(days=1))["status"], state)

    def test_expiry_is_reached_at_the_exact_instant(self) -> None:
        self.assertEqual(self.derive(expires=timedelta(0), review=timedelta(0))["status"], "expired")
        self.assertEqual(self.derive(expires=timedelta(microseconds=1), review=timedelta(0))["status"], "effective")

    def test_invalidation_takes_precedence_and_names_its_reason(self) -> None:
        self.assertEqual(self.derive(current=None), {"status": "invalidated", "reason": "finding_missing",
                                                     "review_overdue": False})
        self.assertEqual(self.derive(current="other")["reason"], "subject_changed")
        self.assertEqual(self.derive(citations=False)["reason"], "citation_missing")
        self.assertEqual(self.derive(citations=False, content=False)["reason"], "citation_missing")
        self.assertEqual(self.derive(content=False)["reason"], "citation_changed")
        self.assertEqual(self.derive("proposed", current="other")["status"], "invalidated")
        self.assertEqual(self.derive(current="other", expires=-timedelta(days=1))["status"], "invalidated")

    def test_review_overdue_is_flagged_only_on_effective_records(self) -> None:
        self.assertTrue(self.derive(review=timedelta(0))["review_overdue"])
        self.assertFalse(self.derive("proposed", review=timedelta(0))["review_overdue"])

    def test_an_unknown_stored_state_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            self.derive("deleted")


class RequestContractTests(unittest.TestCase):
    def test_a_valid_proposal_parses_with_aware_times(self) -> None:
        parsed = c.ProposeRequest.model_validate(proposal())
        self.assertEqual(parsed.expires_at.tzinfo is not None, True)
        self.assertEqual(parsed.citations[0].evidence_ref, "ev-1")

    def test_client_supplied_authority_and_unknown_fields_are_refused(self) -> None:
        for extra in ("issuer_id", "approver_id", "actor_id", "state", "site_id", "status", "disposition"):
            with self.assertRaises(ValidationError, msg=extra):
                c.ProposeRequest.model_validate(proposal(**{extra: "x"}))
        with self.assertRaises(ValidationError):
            c.ProposeRequest.model_validate(proposal(citations=[{**CITATION, "present": True}]))

    def test_bounds_on_text_citations_identifiers_and_revisions(self) -> None:
        bad = [
            {"rationale": "too short"}, {"rationale": " " * 40}, {"rationale": "x" * 2001},
            {"rationale": "contains a bell character \x07 which is refused here"},
            {"rationale": "contains a bidi override ‮ which is refused here too"},
            {"citations": []}, {"citations": [CITATION] * 9},
            {"citations": [{**CITATION, "evidence_ref": ""}]}, {"citations": [{**CITATION, "source": "s" * 129}]},
            {"finding_id": "fnd_short"}, {"finding_id": "../" + "a" * 32}, {"owner_id": "someone"},
            {"expected_revision": -1}, {"expected_revision": "0"}, {"expected_revision": True},
            {"expected_subject_digest": "a" * 64}, {"review_by": "2027-01-16T00:00:00"},
            {"expires_at": "2027-03-16"},
        ]
        for change in bad:
            with self.assertRaises(ValidationError, msg=change):
                c.ProposeRequest.model_validate(proposal(**change))

    def test_duplicate_citations_are_refused(self) -> None:
        with self.assertRaises(ValidationError):
            c.ProposeRequest.model_validate(proposal(citations=[CITATION, dict(CITATION)]))

    def test_rationale_keeps_line_breaks_and_is_trimmed(self) -> None:
        parsed = c.ProposeRequest.model_validate(proposal(rationale="  First line of reasoning here.\nSecond line.  "))
        self.assertEqual(parsed.rationale, "First line of reasoning here.\nSecond line.")

    def test_action_bodies_are_strict(self) -> None:
        c.ApproveRequest.model_validate({"expected_revision": 1})
        with self.assertRaises(ValidationError):
            c.ApproveRequest.model_validate({"expected_revision": 1, "approver_id": "x"})
        c.CloseRequest.model_validate({"expected_revision": 2, "reason": "No longer applies"})
        for body in ({"expected_revision": 2}, {"expected_revision": 2, "reason": ""},
                     {"expected_revision": 2, "reason": "r" * 501}):
            with self.assertRaises(ValidationError, msg=body):
                c.CloseRequest.model_validate(body)
        c.ReviewRequest.model_validate({"expected_revision": 2, "review_by": "2027-02-01T00:00:00Z",
                                        "note": "Still a false positive"})
        with self.assertRaises(ValidationError):
            c.ReviewRequest.model_validate({"expected_revision": 2, "review_by": "2027-02-01T00:00:00Z",
                                            "note": "ok", "expires_at": "2027-09-01T00:00:00Z"})

    def test_window_rules(self) -> None:
        c.check_window(NOW, NOW + timedelta(days=1), NOW + timedelta(days=365))
        for review, expires in [(NOW + timedelta(days=1), NOW), (NOW, NOW + timedelta(days=2)),
                                (NOW + timedelta(days=3), NOW + timedelta(days=2)),
                                (NOW + timedelta(days=1), NOW + timedelta(days=365, seconds=1))]:
            with self.assertRaises(c.SuppressionReviewError, msg=(review, expires)) as caught:
                c.check_window(NOW, review, expires)
            self.assertEqual((caught.exception.status, caught.exception.code), (400, "invalid_window"))

    def test_citation_content_digest_covers_only_the_summary(self) -> None:
        self.assertEqual(c.content_digest("Package banner 1.2.3"), c.content_digest("Package banner 1.2.3"))
        self.assertNotEqual(c.content_digest("Package banner 1.2.3"), c.content_digest("Package banner 1.2.4"))
        self.assertRegex(c.content_digest(""), r"^[0-9a-f]{64}$")

    def test_site_identifiers_refuse_dot_segments(self) -> None:
        import re

        for site in ("site-a", "a.b", "_", "x" * 128):
            self.assertTrue(c.site_id_valid(site), site)
            self.assertIsNotNone(re.fullmatch(c.SITE_ID, site), site)
        for site in (".", "..", "...", "", "x" * 129, "a/b"):
            self.assertFalse(c.site_id_valid(site), site)

    def test_idempotency_keys_and_digests(self) -> None:
        for key in ("a" * 16, "A-b_c" + "9" * 123):
            self.assertEqual(c.check_idempotency_key(key), key)
        for key in (None, "", "a" * 15, "a" * 129, "has space here!!", "é" * 20):
            with self.assertRaises(c.SuppressionReviewError) as caught:
                c.check_idempotency_key(key)
            self.assertEqual(caught.exception.status, 400)
        self.assertNotEqual(c.idempotency_digest("site-a", "opr_1", "k" * 16),
                            c.idempotency_digest("site-b", "opr_1", "k" * 16))
        self.assertEqual(c.payload_digest("approve", {"b": 1, "a": NOW}), c.payload_digest("approve", {"a": NOW, "b": 1}))
        self.assertNotEqual(c.payload_digest("approve", {"a": 1}), c.payload_digest("reject", {"a": 1}))


REVIEW = "srv_" + "c" * 32
ISSUER = "opr_" + "2" * 32
APPROVER = "opr_" + "3" * 32
KEY = "k" * 16
_REVIEW_FETCH = "SELECT * FROM suppression_reviews WHERE review_id = :r AND site_id = :s"
_REPLAY_FETCH = "ev.idempotency_digest = :d"


class _Result:
    def __init__(self, row):
        self._row = row

    def mappings(self):
        return self

    def first(self):
        return self._row


class _Connection:
    """Answers only the review-row fetch and the idempotency lookup, each filtered by the bound site, exactly as
    the store's SQL does. Any other statement (a write, a subject bump) fails the test."""

    def __init__(self, reviews, events=()):
        self.reviews, self.events, self.statements = reviews, list(events), []

    def execute(self, statement, params=None):
        sql, params = " ".join(str(statement).split()), dict(params or {})
        self.statements.append((sql, params))
        if sql.startswith(_REVIEW_FETCH):
            row = self.reviews.get(params["r"])
            return _Result(dict(row) if row is not None and row["site_id"] == params["s"] else None)
        if _REPLAY_FETCH in sql:
            hit = next((e for e in self.events
                        if (e["site_id"], e["actor_id"], e["receipt"]) == (params["site_id"], params["a"], params["d"])),
                       None)
            return _Result(None if hit is None else {k: v for k, v in hit.items() if k != "receipt"})
        raise AssertionError(f"unexpected statement after a refused write: {sql[:120]}")

    def fetched(self, marker):
        return [params for sql, params in self.statements if marker in sql]


def stored_review(*, revision=2, state="proposed", site="site-a"):
    approved = state == "approved"
    return {"review_id": REVIEW, "site_id": site, "finding_id": FINDING, "disposition": c.DISPOSITION,
            "state": state, "revision": revision, "subject_digest": c.subject_digest(SUBJECT),
            "subject": c.subject_snapshot(SUBJECT),
            "citations": [{**CITATION, "summary_digest": c.content_digest("Package banner 1.2.3"),
                           "observed_at": None}],
            "rationale": proposal()["rationale"], "owner_id": "opr_" + "1" * 32, "issuer_id": ISSUER,
            "issued_at": NOW - timedelta(days=1), "review_by": NOW + timedelta(days=30),
            "expires_at": NOW + timedelta(days=60), "approver_id": APPROVER if approved else None,
            "approved_at": NOW if approved else None, "last_reviewed_by": None, "last_reviewed_at": None,
            "last_review_note": None, "closed_by": None, "closed_at": None, "close_reason": None}


def record_view(row):
    """The joined projection ``_RECORDS`` returns for a stored row whose subject and citations are current."""

    view = {**row, "current_finding_id": row["finding_id"], "citations_present": True, "citations_current": True}
    view.update({f"current_{field}": SUBJECT[field] for field in c.SUBJECT_FIELDS
                 if field not in ("site_id", "finding_id")})
    for prefix in ("ow", "iss", "apr", "lrv", "cls"):
        view.update({f"{prefix}_name": None, f"{prefix}_granted": False})
    return view


def review_store(site, actor, connection, *, subject_revision=0):
    """The production write path over ``connection``; only authority, locking and the site-scoped record read
    are stubbed, and every helper that binds, closes or writes refuses to run."""

    s = store.SqlSuppressionReviewStore({"site_id": site, "token_digest": "t", "operator_id": actor,
                                         "session_id": "ses", "administrator": False})
    s._engine = lambda: SimpleNamespace(begin=lambda: contextlib.nullcontext(connection))
    s._authorize = lambda _conn, _permission, *, lock: {
        "operator_id": actor, "administrator": False, "session_id": "ses", "authenticated_at": NOW, "now": NOW,
        "role": "reviewer"}
    s._lock_subject = lambda _conn, _finding, _at: subject_revision
    s._finding = lambda _conn, finding_id, *, lock=False: (
        dict(SUBJECT) if (site, finding_id) == (SUBJECT["site_id"], FINDING) else None)

    def record(_conn, review_id):
        row = connection.reviews.get(review_id)
        return record_view(row) if row is not None and row["site_id"] == site else None

    s._record = record
    for name in ("_bind", "_live", "_save", "_event", "_owner_eligible", "_present"):
        def refuse(*_args, _name=name, **_kwargs):
            raise AssertionError(f"{_name} reached")
        setattr(s, name, refuse)
    return s


def action_payloads(revision):
    amend = {k: v for k, v in proposal(expected_revision=revision).items() if k != "finding_id"}
    return {"amend": amend, "approve": {"expected_revision": revision},
            "reject": {"expected_revision": revision, "reason": "Not a false positive"},
            "revoke": {"expected_revision": revision, "reason": "No longer applies"},
            "review": {"expected_revision": revision, "review_by": "2027-01-20T00:00:00Z",
                       "note": "Still a false positive"}}


class StaleRevisionTests(unittest.TestCase):
    def assertRefused(self, call, status, code):
        with self.assertRaises(c.SuppressionReviewError) as caught:
            call()
        self.assertEqual((caught.exception.status, caught.exception.code), (status, code))

    def test_a_proposal_against_any_other_subject_revision_is_refused_before_binding(self) -> None:
        for expected in (0, 2, 4):
            connection = _Connection({})
            s = review_store("site-a", ISSUER, connection, subject_revision=3)
            request = c.ProposeRequest.model_validate(proposal(expected_revision=expected))
            self.assertRefused(lambda: s.propose(request, KEY), 409, "revision_conflict")
            # Only the site-scoped replay lookup ran: nothing was bound, closed or written.
            self.assertEqual([p["site_id"] for p in connection.fetched(_REPLAY_FETCH)], ["site-a"])
            self.assertEqual(len(connection.statements), 1, expected)
        # The matching revision passes the check and proceeds to binding, so the refusal above is the gate.
        s = review_store("site-a", ISSUER, _Connection({}), subject_revision=3)
        with self.assertRaisesRegex(AssertionError, "_bind reached"):
            s.propose(c.ProposeRequest.model_validate(proposal(expected_revision=3)), KEY)

    def test_every_action_with_a_stale_review_revision_is_refused_without_writing(self) -> None:
        for state, actions in (("proposed", ("amend", "approve", "reject")), ("approved", ("revoke", "review"))):
            for expected in (1, 3):
                for action in actions:
                    connection = _Connection({REVIEW: stored_review(revision=2, state=state)})
                    s = review_store("site-a", APPROVER, connection)
                    self.assertRefused(lambda: s.act(REVIEW, action, action_payloads(expected)[action], KEY),
                                       409, "revision_conflict")
                    # The revision was compared against the row locked in the session's own site.
                    fetched = connection.fetched(_REVIEW_FETCH)
                    self.assertEqual([p["s"] for p in fetched], ["site-a"], (action, expected))
                    self.assertTrue(all(sql.endswith("FOR UPDATE") for sql, _ in connection.statements
                                        if sql.startswith(_REVIEW_FETCH)))
                    self.assertEqual(len(connection.statements), 2, (action, expected))

    def test_a_stale_revision_on_another_sites_review_is_not_found_not_a_conflict(self) -> None:
        for expected in (1, 2, 3):
            connection = _Connection({REVIEW: stored_review(revision=2, site="site-a")})
            s = review_store("site-b", APPROVER, connection)
            self.assertRefused(lambda: s.act(REVIEW, "approve", {"expected_revision": expected}, KEY), 404, None)
            # Neither the stored revision nor any replay outside site-b was consulted.
            self.assertEqual(connection.fetched(_REVIEW_FETCH), [])
            self.assertEqual(connection.fetched(_REPLAY_FETCH), [])

    def test_an_identical_replay_returns_its_receipt_although_its_revision_is_now_stale(self) -> None:
        approved = stored_review(revision=2, state="approved")
        request = c.payload_digest("approve", {"expected_revision": 1, "review_id": REVIEW})
        event = {"event_id": 7, "site_id": "site-a", "finding_id": FINDING, "review_id": REVIEW, "revision": 2,
                 "action": "approved", "actor_id": APPROVER, "actor_role": "reviewer", "occurred_at": NOW,
                 "note": None, "snapshot": {}, "payload_digest": request, "actor_name": None, "actor_granted": False,
                 "receipt": c.idempotency_digest("site-a", APPROVER, KEY)}

        connection = _Connection({REVIEW: approved}, [event])
        result = review_store("site-a", APPROVER, connection).act(REVIEW, "approve", {"expected_revision": 1}, KEY)
        self.assertTrue(result["replayed"])
        self.assertEqual((result["event"]["event_id"], result["event"]["revision"]), (7, 2))
        self.assertEqual((result["review"]["revision"], result["review"]["status"]), (2, "effective"))
        self.assertEqual(connection.fetched(_REVIEW_FETCH), [])

        # The same stale body under a fresh key is a new request and is refused.
        connection = _Connection({REVIEW: approved}, [event])
        s = review_store("site-a", APPROVER, connection)
        self.assertRefused(lambda: s.act(REVIEW, "approve", {"expected_revision": 1}, "f" * 16),
                           409, "revision_conflict")
        # The original key with a different body is not a replay.
        self.assertRefused(lambda: s.act(REVIEW, "approve", {"expected_revision": 2}, KEY),
                           409, "idempotency_key_reused")
        # Another operator presenting the same key has no receipt and meets the stale revision.
        other = review_store("site-a", ISSUER, _Connection({REVIEW: approved}, [event]))
        self.assertRefused(lambda: other.act(REVIEW, "approve", {"expected_revision": 1}, KEY),
                           409, "revision_conflict")


class BoundaryTests(unittest.TestCase):
    LANE = ("suppression_review_contracts.py", "suppression_review_store.py", "suppression_review_api.py")

    def test_lane_modules_import_no_advisor_transport_collector_or_development_files(self) -> None:
        forbidden = ("ai_advisor", "local_ai", "advisor", "transport", "collector", "sensor", "agents", "claude",
                     "codex", "finding_store", "findings", "decisions", "verification")
        for name in self.LANE:
            tree = ast.parse((APP / name).read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                modules = []
                if isinstance(node, ast.ImportFrom):
                    modules = [node.module or ""] + [alias.name for alias in node.names]
                elif isinstance(node, ast.Import):
                    modules = [alias.name for alias in node.names]
                for module in modules:
                    for word in forbidden:
                        self.assertNotIn(word, module.split("."), (name, module))

    def test_the_lane_never_writes_findings_decisions_verification_or_evidence(self) -> None:
        import re

        source = "\n".join((APP / name).read_text(encoding="utf-8") for name in self.LANE)
        for table in ("findings", "finding_evidence", "finding_decisions", "finding_decision_history",
                      "finding_verification_history", "finding_work_items", "control_tower_assets"):
            self.assertIsNone(re.search(rf"(?i)\b(UPDATE|INSERT\s+INTO|DELETE\s+FROM)\s+{table}\b", source), table)

    def test_the_schema_keeps_history_append_only_and_one_live_record_per_finding(self) -> None:
        sql = (APP / "suppression_review_schema.sql").read_text(encoding="utf-8")
        self.assertIn("BEFORE UPDATE OR DELETE ON suppression_review_events", sql)
        self.assertIn("BEFORE TRUNCATE ON suppression_review_events", sql)
        self.assertIn("BEFORE DELETE ON suppression_reviews", sql)
        self.assertRegex(sql, r"UNIQUE INDEX[^;]*suppression_reviews \(site_id, finding_id\)\s+WHERE state IN "
                              r"\('proposed', 'approved'\)")

    def test_permissions_reuse_the_existing_suppression_authority(self) -> None:
        from app import operator_access as oa

        self.assertEqual((c.READ_PERMISSION, c.WRITE_PERMISSION), ("findings.read", "findings.suppress"))
        self.assertIn(c.WRITE_PERMISSION, oa.site_permissions("reviewer"))
        for role in ("viewer", "responder"):
            self.assertNotIn(c.WRITE_PERMISSION, oa.site_permissions(role))
            self.assertIn(c.READ_PERMISSION, oa.site_permissions(role))


# ------------------------------------------------------------------ integration

TABLES = ("suppression_review_subjects", "suppression_reviews", "suppression_review_events")
SITE_BASE = "/api/v1/sites/site-a/suppression-reviews"
REVIEW_PATH = SITE_BASE + "/srv_" + "b" * 32
# RFC 3339 at the backend's microsecond precision with an explicit offset: the longest legitimate form.
LONGEST_TIME = "2027-01-01T00:00:00.123456+00:00"
WIDE = "\U0001F600"  # one code point, four UTF-8 bytes: the widest character any text field accepts


def compact(value: dict) -> bytes:
    """The request body a conforming client (the bridge) sends: compact JSON in UTF-8."""

    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def largest_disposition(*, amend: bool = False) -> bytes:
    body = {"expected_subject_digest": "sha256:" + "f" * 64, "expected_revision": 2_000_000_000,
            "rationale": WIDE * 2000, "owner_id": "opr_" + "1" * 32, "review_by": LONGEST_TIME,
            "expires_at": LONGEST_TIME,
            "citations": [{"evidence_ref": WIDE * 255 + str(index), "evidence_type": WIDE * 128, "source": WIDE * 128}
                          for index in range(c.MAX_CITATIONS)]}
    if not amend:
        body["finding_id"] = FINDING
    return compact(body)


def call(method: str, path: str, body: bytes = b"", *, headers: tuple[tuple[str, str], ...] = (),
         chunked: bool = False, query: str = "") -> tuple[int, dict[str, str]]:
    """One request through the product application object, middleware included, without a server or database."""

    import asyncio

    from app.main import app

    if chunked:
        parts = [body[index:index + 4096] for index in range(0, len(body), 4096)] or [b""]
        messages = [{"type": "http.request", "body": part, "more_body": index < len(parts) - 1}
                    for index, part in enumerate(parts)]
    else:
        headers = (("content-length", str(len(body))), *headers)
        messages = [{"type": "http.request", "body": body, "more_body": False}]
    sent: list[dict] = []

    async def receive() -> dict:
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(message: dict) -> None:
        sent.append(message)

    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http",
             "path": path, "raw_path": path.encode(), "query_string": query.encode(), "root_path": "",
             "headers": [(name.lower().encode("latin-1"), value.encode("latin-1")) for name, value in headers],
             "client": ("127.0.0.1", 50000), "server": ("testserver", 80), "state": {}}
    asyncio.run(app(scope, receive, send))
    start = next(message for message in sent if message["type"] == "http.response.start")
    return start["status"], {name.decode("latin-1").lower(): value.decode("latin-1")
                             for name, value in start["headers"]}


JSON = (("content-type", "application/json"),)


class MigrationRegistrationTests(unittest.TestCase):
    """The reviewed schema is migration 0026, placed serially after migrations 0001-0025,
    and must pass the canonical migration verifier, which compares every declared
    check with its PostgreSQL rendering after the migration runs. The serially placed
    web monitoring migration 0027 and provisional source retirement migration 0028 follow it
    and change nothing it declares."""

    def setUp(self) -> None:
        from app.schema_migrations import MIGRATION_DIRECTORY, discover_migrations, schema_contract

        self.path = MIGRATION_DIRECTORY / "0026_suppression_review.sql"
        self.migrations = discover_migrations()
        self.contract = schema_contract(self.migrations[:26])
        self.before = schema_contract(self.migrations[:25])
        self.full = schema_contract(self.migrations)

    def test_the_reviewed_schema_is_registered_byte_for_byte_as_the_next_migration(self) -> None:
        self.assertEqual(self.path.read_bytes(), (APP / "suppression_review_schema.sql").read_bytes())
        registered = self.migrations[25]
        self.assertEqual((registered.version, registered.name), (26, "suppression_review"))
        self.assertEqual(registered.identifier, "0026_suppression_review")
        self.assertEqual(registered.checksum, hashlib.sha256(self.path.read_bytes()).hexdigest())
        self.assertEqual([item.version for item in self.migrations], list(range(1, 32)))
        self.assertEqual(self.migrations[24].identifier, "0025_asset_ownership")
        self.assertEqual(self.migrations[26].identifier, "0027_web_monitoring")
        self.assertEqual(self.migrations[27].identifier, "0028_source_retirement")
        self.assertEqual(self.migrations[28].identifier, "0029_license_policy")
        self.assertEqual(self.migrations[29].identifier, "0030_router_connectors")
        self.assertEqual(self.migrations[30].identifier, "0031_asset_guid")
        self.assertTrue(registered.sql.startswith("-- Migration 0026"))

    def test_the_later_serial_migration_changes_nothing_this_one_declares(self) -> None:
        for table in TABLES:
            self.assertEqual(self.full.columns[table], self.contract.columns[table], table)
            self.assertEqual(self.full.check_constraints.get(table), self.contract.check_constraints.get(table), table)
        for name in set(self.contract.indexes) - set(self.before.indexes):
            self.assertEqual(self.full.indexes[name], self.contract.indexes[name], name)

    def test_the_migration_is_additive_and_changes_no_earlier_table(self) -> None:
        self.assertEqual(set(self.contract.columns) - set(self.before.columns), set(TABLES))
        for table, columns in self.before.columns.items():
            self.assertEqual(self.contract.columns[table], columns, table)
            self.assertEqual(self.contract.check_constraints.get(table), self.before.check_constraints.get(table), table)
        self.assertEqual(set(self.contract.indexes) - set(self.before.indexes),
                         {"uq_suppression_reviews_live", "idx_suppression_reviews_site",
                          "uq_suppression_review_events_receipt", "idx_suppression_review_events_review"})
        self.assertEqual(self.contract.indexes["uq_suppression_reviews_live"],
                         ("suppression_reviews", True, ("site_id", "finding_id"), "state in('proposed','approved')"))
        sql = self.migrations[25].sql
        self.assertIsNone(re.search(r"(?i)\b(ALTER\s+TABLE|DROP\s+(TABLE|INDEX|COLUMN)|UPDATE\s+\w+\s+SET|"
                                    r"DELETE\s+FROM|INSERT\s+INTO|TRUNCATE\s+(?!ON\b)\w)", sql))

    def test_every_check_uses_a_form_the_verifier_normalizes_like_postgresql(self) -> None:
        for table in TABLES:
            checks = self.contract.check_constraints[table]
            self.assertTrue(checks, table)
            for check in checks:
                # PostgreSQL renders BETWEEN on an expression, NOT IN and "+ interval" differently from the
                # declaration, and the verifier only rewrites BETWEEN on a bare column and IN.
                self.assertNotRegex(check, r"\) between |\bnot in\(|\binterval '", (table, check))
                # PostgreSQL parenthesizes "IN" inside AND/OR; declare it the same way (as migration 0009 does).
                if re.search(r" (and|or) ", check):
                    self.assertNotRegex(check, r"(^|[^(])\b[a-z_]+ in\(", (table, check))

    def test_predicted_postgresql_renderings_satisfy_the_declared_checks(self) -> None:
        from app.schema_migrations import _normalize_sql_fragment

        rendered = {
            "suppression_reviews": (
                "(expires_at - issued_at) <= '365 days'::interval",
                "char_length(rationale) >= 20", "char_length(rationale) <= 2000",
                "jsonb_array_length(citations) >= 1", "jsonb_array_length(citations) <= 8",
                "(state = ANY (ARRAY['proposed'::text, 'rejected'::text, 'superseded'::text])) "
                "OR approver_id IS NOT NULL",
                "(state = ANY (ARRAY['proposed'::text, 'approved'::text])) OR closed_by IS NOT NULL",
                "(state = ANY (ARRAY['rejected'::text, 'revoked'::text, 'superseded'::text])) OR closed_by IS NULL",
                "state = ANY (ARRAY['proposed'::text, 'approved'::text, 'rejected'::text, 'revoked'::text, "
                "'superseded'::text])",
                "issued_at < review_by AND review_by <= expires_at", "revision >= 1 AND revision <= 200",
            ),
            "suppression_review_events": (
                "action = 'superseded'::text OR idempotency_digest IS NOT NULL",
                "action <> 'superseded'::text OR idempotency_digest IS NULL",
                "char_length(note) >= 1", "char_length(note) <= 500",
            ),
        }
        for table, items in rendered.items():
            for item in items:
                self.assertIn(_normalize_sql_fragment(item), self.contract.check_constraints[table], item)


class ProductMountTests(unittest.TestCase):
    def test_the_product_application_mounts_every_route_with_the_protected_dependency(self) -> None:
        from unittest.mock import patch

        from fastapi import HTTPException

        from app.main import app
        from app.operator_access_api import mark_protected_request

        base = "/api/v1/sites/{site_id}/suppression-reviews"
        expected = {
            (base, "get"), (base, "post"), (base + "/finding", "get"),
            (base + "/preview", "get"), (base + "/{review_id}", "get"),
            (base + "/{review_id}/history", "get"),
            *((base + "/{review_id}/" + action, "post")
              for action in ("amend", "approve", "reject", "revoke", "review")),
        }
        # The supported OpenAPI surface works with both grouped and flattened router registration.
        mounted = {(path, method) for path, operations in app.openapi()["paths"].items()
                   if path.startswith(base)
                   for method in operations
                   if method in {"get", "post", "put", "patch", "delete", "head", "options", "trace"}}
        self.assertEqual(mounted, expected)
        # Mounted flat like the other routers in the application, so every route listing sees each route once.
        flat = [(route.path, method.lower()) for route in app.routes if getattr(route, "path", "").startswith(base)
                for method in getattr(route, "methods", ())]
        self.assertEqual(sorted(flat), sorted(expected))
        self.assertEqual([route for route in app.routes if not hasattr(route, "path")], [])

        # Exercise the actual application routing and the actual registered dependency. A sentinel
        # stops before any store operation; without the dependency it cannot be returned.
        observed: list[dict] = []

        def observe_protected_request(request: Request) -> None:
            observed.append(dict(request.path_params))
            mark_protected_request(request)
            raise HTTPException(status_code=418, detail="protected dependency test")

        amend = proposal(expected_revision=1)
        del amend["finding_id"]
        bodies = {
            base: proposal(),
            base + "/{review_id}/amend": amend,
            base + "/{review_id}/approve": {"expected_revision": 1},
            base + "/{review_id}/reject": {"expected_revision": 1, "reason": "No longer applies"},
            base + "/{review_id}/revoke": {"expected_revision": 1, "reason": "No longer applies"},
            base + "/{review_id}/review": {"expected_revision": 1, "review_by": "2027-02-01T00:00:00Z",
                                          "note": "Reviewed"},
        }
        review_id = "srv_" + "b" * 32
        with patch.dict(app.dependency_overrides, {mark_protected_request: observe_protected_request}):
            for template, method in sorted(expected):
                with self.subTest(path=template, method=method):
                    observed.clear()
                    path = template.replace("{site_id}", "site-a").replace("{review_id}", review_id)
                    payload = compact(bodies[template]) if method == "post" else b""
                    status, headers = call(method.upper(), path, payload,
                                           headers=JSON if method == "post" else (),
                                           query=f"finding_id={FINDING}" if template.endswith(("/finding", "/preview")) else "")
                    self.assertEqual(status, 418)
                    self.assertEqual(headers.get("cache-control"), "no-store")
                    params = {"site_id": "site-a"}
                    if "{review_id}" in template:
                        params["review_id"] = review_id
                    # Fixed reads must win over the dynamic review-id route.
                    self.assertEqual(observed, [params])

    def test_the_body_limit_admits_the_largest_valid_disposition_and_little_more(self) -> None:
        propose, amend = largest_disposition(), largest_disposition(amend=True)
        c.ProposeRequest.model_validate_json(propose)
        c.AmendRequest.model_validate_json(amend)
        # The same value bounds the bridge (frontend/lib/suppression-review.ts maxWriteBodyBytes).
        self.assertEqual(c.MAX_DISPOSITION_BODY_BYTES, 25 << 10)
        self.assertLessEqual(len(propose), c.MAX_DISPOSITION_BODY_BYTES)
        self.assertLess(c.MAX_DISPOSITION_BODY_BYTES - len(propose), 1024)
        # Every other action fits the unchanged site default, so its limit is not raised.
        for model, body in ((c.CloseRequest, {"expected_revision": 200, "reason": WIDE * 500}),
                            (c.ReviewRequest, {"expected_revision": 200, "review_by": LONGEST_TIME,
                                               "note": WIDE * 500})):
            model.model_validate_json(compact(body))
            self.assertLessEqual(len(compact(body)), 16 << 10)
        for path in (SITE_BASE, REVIEW_PATH + "/amend"):
            self.assertTrue(c.DISPOSITION_WRITE_PATH.fullmatch(path), path)
        for path in (REVIEW_PATH + "/approve", REVIEW_PATH + "/reject", SITE_BASE + "/preview",
                     "/api/v1/sites/site-a/exclusions", "/api/v1/sites/a/b/suppression-reviews"):
            self.assertIsNone(c.DISPOSITION_WRITE_PATH.fullmatch(path), path)

    def test_largest_valid_bodies_reach_the_gate_and_one_byte_more_is_refused(self) -> None:
        for path, body in ((SITE_BASE, largest_disposition()), (REVIEW_PATH + "/amend", largest_disposition(amend=True))):
            status, headers = call("POST", path, body, headers=JSON)
            # No session: refused by the operator gate, after the body limit and validation passed.
            self.assertIn(status, (401, 403), path)
            self.assertEqual(headers.get("cache-control"), "no-store", path)
            oversized = b"{" + b" " * (c.MAX_DISPOSITION_BODY_BYTES - 1) + b"}"
            for chunked in (False, True):
                status, headers = call("POST", path, oversized, headers=JSON, chunked=chunked)
                self.assertEqual(status, 413, (path, chunked))
                self.assertEqual(headers.get("cache-control"), "no-store", (path, chunked))

    def test_limits_of_other_endpoints_are_unchanged(self) -> None:
        over_default = b"{" + b" " * (16 << 10) + b"}"
        for path in (REVIEW_PATH + "/approve", REVIEW_PATH + "/review", "/api/v1/sites/site-a/sbom/asset-1/history"):
            self.assertEqual(call("POST", path, over_default, headers=JSON)[0], 413, path)
        status, headers = call("POST", "/api/v1/sites/site-a/exclusions", b"{" + b" " * (32 << 10) + b"}", headers=JSON)
        self.assertEqual(status, 413)
        # The suppression review cache policy is not applied to other routes.
        self.assertNotEqual(headers.get("cache-control"), "no-store")

    def test_every_refusal_before_and_after_routing_is_sent_with_no_store(self) -> None:
        cases = {
            "invalid length metadata": ("POST", SITE_BASE, b"{}", (("content-length", "x"),) + JSON, False),
            "malformed json": ("POST", SITE_BASE, b"{", JSON, False),
            "invalid json body on an action": ("POST", REVIEW_PATH + "/approve", b"[", JSON, False),
            "unknown action": ("POST", REVIEW_PATH + "/delete", b"{}", JSON, False),
            "unsupported method": ("PUT", SITE_BASE, b"{}", JSON, False),
            "trailing slash": ("GET", SITE_BASE + "/", b"", (), False),
            "invalid review identifier": ("GET", SITE_BASE + "/srv_x", b"", (), False),
            "anonymous read": ("GET", SITE_BASE, b"", (), False),
        }
        for label, (method, path, body, headers, chunked) in cases.items():
            if label == "invalid length metadata":
                status, sent = self._raw(method, path, body, headers)
            else:
                status, sent = call(method, path, body, headers=headers, chunked=chunked)
            self.assertGreaterEqual(status, 300, label)
            self.assertEqual(sent.get("cache-control"), "no-store", label)

    @staticmethod
    def _raw(method: str, path: str, body: bytes, headers: tuple[tuple[str, str], ...]) -> tuple[int, dict[str, str]]:
        """``call`` with the caller's own Content-Length header (sent as a chunked body so none is added)."""

        return call(method, path, body, headers=headers, chunked=True)


if __name__ == "__main__":
    unittest.main()
