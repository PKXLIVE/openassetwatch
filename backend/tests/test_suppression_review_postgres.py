"""Gated PostgreSQL tests for reviewed false-positive suppression.

Runs with the operator access gate (``OPENASSETWATCH_OPERATOR_ACCESS_POSTGRES_TEST=1``) against a disposable
PostgreSQL server only. Each test creates and drops its own database through the operator fixture.

The operator fixture migrates each database with the canonical migration runner (which applies provisional
migration ``0026_suppression_review`` and verifies the resulting schema) and serves the product application, which
mounts the suppression review router. Nothing here applies schema or builds its own application.

The existing ``findings.suppress`` permission (reviewer role and administrator) is reused, so no role table is
patched.

``l_browser_standalone_seed`` seeds a disposable, laboratory-declared database for the opt-in real-API suppression
review browser check in ``frontend/tests/workspaces.browser.mjs`` (``OAW_L_REAL_API=1``).
``SuppressionReviewBrowserSeedTests.test_l_browser_seed_contract`` pins what it seeds, what it refuses and the server
answers the browser check relies on.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import secrets
import stat
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import date, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Mapping
from unittest.mock import patch

from sqlalchemy import text

from tests import test_operator_access_postgres as operators

MIGRATION = "0026_suppression_review.sql"
F1 = "fnd_" + "1" * 32
F2 = "fnd_" + "2" * 32
FB = "fnd_" + "b" * 32
UNKNOWN = "fnd_" + "9" * 32
BASE = "/sites/{site}/suppression-reviews"
RATIONALE = "The detector misreads the vendor build string on this appliance."
KEY = "fixed-replay-key-0001"  # Never produced by key(), which yields review-key-NNN.


SEED = """
INSERT INTO finding_evaluation_runs (run_id, trigger_type, ruleset_version, status, started_at)
VALUES ('frun_supp', 'test', 'oaw.findings.v1', 'completed', now());
INSERT INTO findings (finding_id, dedupe_key, rule_id, rule_version, engine_version, category, subject_type, site_id,
    asset_id, title, description, recommendation, severity, confidence, status, evidence_freshness, first_seen_at,
    last_seen_at, evaluated_at, last_evaluation_run_id)
VALUES
    (:f1, 'fdk_1', 'fixture-observation', 1, 'oaw.findings.v1', 'vulnerability', 'asset', 'site-a', 'asset-a1',
     'Vulnerable build', 'd', 'r', 'high', 0.9, 'active', 'fresh', now(), now(), now(), 'frun_supp'),
    (:f2, 'fdk_2', 'fixture-observation', 1, 'oaw.findings.v1', 'vulnerability', 'asset', 'site-a', 'asset-a2',
     'Other build', 'd', 'r', 'medium', 0.8, 'active', 'fresh', now(), now(), now(), 'frun_supp'),
    (:fb, 'fdk_b', 'fixture-observation', 1, 'oaw.findings.v1', 'vulnerability', 'asset', 'site-b', 'asset-b1',
     'Foreign build', 'd', 'r', 'high', 0.9, 'active', 'fresh', now(), now(), now(), 'frun_supp');
INSERT INTO finding_evidence (finding_id, evidence_ref, evidence_type, source, observed_at, freshness, confidence,
    summary)
VALUES (:f1, 'ev-1', 'observation', 'collector', now(), 'fresh', 0.9, 'Package banner 1.2.3'),
       (:f1, 'ev-2', 'observation', 'collector', now(), 'fresh', 0.9, 'Second observation'),
       (:f2, 'ev-3', 'observation', 'collector', now(), 'fresh', 0.9, 'Third'),
       (:fb, 'ev-b', 'observation', 'collector', now(), 'fresh', 0.9, 'Foreign evidence');
INSERT INTO finding_decisions (finding_id, site_id, schema_version, ruleset_version, decision_state,
    decision_rule_id, action_band, urgency, severity, evidence_confidence, evidence_confidence_value,
    evidence_freshness, exploitation_status, exposure_state, asset_importance, uncertainty_present,
    verification_required, prioritization_excluded, reason_codes, evidence_references, input_digest,
    finding_evaluated_at, evaluated_at, evaluation_run_id, revision)
VALUES (:f1, 'site-a', 'oaw.decision.v1', 'oaw.decision.rules.v1', 'current', 'vulnerability-confirmed', 'plan',
    'scheduled', 'high', 'high', 0.95, 'fresh', 'unknown', 'unknown', 'unknown', FALSE, FALSE, FALSE,
    '["VULNERABILITY_CONFIRMED"]'::jsonb, '[]'::jsonb, :digest, now(), now(), 'frun_supp', 1);
"""


class SuppressionReviewPostgresTests(unittest.TestCase):
    """Composes the operator fixture (its own disposable database) without inheriting its tests."""

    def __getattr__(self, name: str) -> Any:
        fixture = self.__dict__.get("pg")
        if fixture is None:
            raise AttributeError(name)
        return getattr(fixture, name)

    def setUp(self) -> None:
        if not operators.ENABLED:
            self.skipTest("requires isolated disposable operator PostgreSQL")
        self.pg = operators.OperatorAccessPostgresTests()
        self.addCleanup(self.pg.doCleanups)
        self.pg.setUp()
        self.addCleanup(self.pg.tearDown)
        # The operator fixture declares its own disposable database laboratory. Exercise the operational
        # read boundary instead; ordinary non-advisory fixture observations remain eligible.
        self.assertRegex(self.database_name, operators.DATABASE_NAME)
        with self.admin_engine.connect() as admin:
            admin.exec_driver_sql(f'ALTER DATABASE "{self.database_name}" RESET openassetwatch.isolation')
        with self.database_engine.begin() as connection:
            for statement in [s for s in SEED.split(";") if s.strip()]:
                connection.execute(text(statement), {"f1": F1, "f2": F2, "fb": FB, "digest": "a" * 64})
        self.root = self.admin()
        self.viewer, self.viewer_browser = self.ready_operator(self.root, "vera", site="site-a")
        self.responder, self.responder_browser = self.ready_operator(self.root, "ross", site="site-a",
                                                                     role="responder")
        self.issuer, self.issuer_browser = self.ready_operator(self.root, "rita", site="site-a", role="reviewer")
        self.approver, self.approver_browser = self.ready_operator(self.root, "rob", site="site-a", role="reviewer")
        self.foreign, self.foreign_browser = self.ready_operator(self.root, "fred", site="site-b", role="reviewer")
        self.keys = 0

    # ----- helpers -----------------------------------------------------------

    def key(self) -> str:
        self.keys += 1
        return f"review-key-{self.keys:012d}"

    def path(self, suffix: str = "", site: str = "site-a") -> str:
        return BASE.format(site=site) + suffix

    def preview(self, browser: Any, finding: str = F1, site: str = "site-a") -> Any:
        return browser.call("GET", self.path(f"/preview?finding_id={finding}", site))

    def window(self, review_days: int = 30, expiry_days: int = 90) -> dict[str, str]:
        now = self.rows("SELECT clock_timestamp() AS now")[0]["now"]
        return {"review_by": (now + timedelta(days=review_days)).isoformat(),
                "expires_at": (now + timedelta(days=expiry_days)).isoformat()}

    def propose(self, browser: Any = None, finding: str = F1, *, site: str = "site-a", key: str | None = None,
                digest: str | None = None, revision: int | None = None, owner: str | None = None,
                citations: list[dict[str, str]] | None = None, **changes: Any) -> Any:
        browser = browser or self.issuer_browser
        if digest is None or revision is None:
            preview = self.preview(browser, finding, site).body
            digest = preview["subject_digest"] if digest is None else digest
            revision = preview["subject_revision"] if revision is None else revision
        body = {"finding_id": finding, "expected_subject_digest": digest, "expected_revision": revision,
                "rationale": RATIONALE, "owner_id": owner or self.viewer["operator_id"],
                "citations": citations or [{"evidence_ref": "ev-1", "evidence_type": "observation",
                                            "source": "collector"}], **self.window(), **changes}
        return browser.call("POST", self.path(site=site), body, headers={"Idempotency-Key": key or self.key()})

    def act(self, browser: Any, review: str, action: str, revision: int, *, site: str = "site-a",
            key: str | None = None, **fields: Any) -> Any:
        return browser.call("POST", self.path(f"/{review}/{action}", site), {"expected_revision": revision, **fields},
                            headers={"Idempotency-Key": key or self.key()})

    def proposed(self) -> dict[str, Any]:
        reply = self.propose()
        self.assertEqual(reply.status, 200, reply.body)
        return reply.body["review"]

    def approved(self) -> dict[str, Any]:
        record = self.proposed()
        reply = self.act(self.approver_browser, record["review_id"], "approve", record["revision"])
        self.assertEqual(reply.status, 200, reply.body)
        return reply.body["review"]

    def finding_view(self, browser: Any = None, finding: str = F1, site: str = "site-a") -> Any:
        return (browser or self.viewer_browser).call("GET", self.path(f"/finding?finding_id={finding}", site))

    def detail(self, review: str, browser: Any = None, site: str = "site-a") -> Any:
        return (browser or self.viewer_browser).call("GET", self.path(f"/{review}", site))

    def history(self, review: str, browser: Any = None) -> Any:
        return (browser or self.viewer_browser).call("GET", self.path(f"/{review}/history"))

    def authoritative(self) -> list[Any]:
        """Every authoritative row the lane must never change."""

        return [self.rows("SELECT * FROM findings ORDER BY finding_id"),
                self.rows("SELECT * FROM finding_evidence ORDER BY evidence_id"),
                self.rows("SELECT * FROM finding_decisions ORDER BY finding_id"),
                self.rows("SELECT * FROM control_tower_assets ORDER BY asset_key")]

    def review_rows(self) -> list[dict[str, Any]]:
        return self.rows("SELECT * FROM suppression_reviews ORDER BY issued_at, review_id")

    def event_rows(self) -> list[dict[str, Any]]:
        return self.rows("SELECT * FROM suppression_review_events ORDER BY event_id")

    def refusals(self) -> list[dict[str, Any]]:
        return self.rows("SELECT operator_id, site_id, outcome, reason FROM operator_auth_events "
                         "WHERE event_type = 'suppression-review' ORDER BY event_id")

    def age(self, review: str, *, days: int) -> None:
        """Move a record's window into the past, as if ``days`` had passed (test-only clock movement)."""

        with self.database_engine.begin() as connection:
            connection.execute(text("""
                UPDATE suppression_reviews SET issued_at = issued_at - make_interval(days => :d),
                    review_by = review_by - make_interval(days => :d), expires_at = expires_at - make_interval(days => :d),
                    approved_at = approved_at - make_interval(days => :d)
                WHERE review_id = :r
            """), {"d": days, "r": review})


class LifecycleTests(SuppressionReviewPostgresTests):
    def test_propose_and_approve_record_a_separate_disposition_and_change_nothing_authoritative(self) -> None:
        before = self.authoritative()
        preview = self.preview(self.issuer_browser)
        self.assertEqual(preview.status, 200, preview.body)
        self.assertIn("no-store", preview.header("Cache-Control"))
        body = preview.body
        self.assertEqual((body["site_id"], body["finding"]["finding_id"], body["subject_revision"]),
                         ("site-a", F1, 0))
        self.assertRegex(body["subject_digest"], r"^sha256:[0-9a-f]{64}$")
        self.assertEqual([e["evidence_ref"] for e in body["evidence"]], ["ev-1", "ev-2"])
        self.assertEqual((body["proposal_allowed"], body["live"]), (True, None))
        self.assertEqual(self.review_rows(), [])  # preview writes nothing

        reply = self.propose()
        self.assertEqual(reply.status, 200, reply.body)
        self.assertIn("no-store", reply.header("Cache-Control"))
        record = reply.body["review"]
        self.assertRegex(record["review_id"], r"^srv_[0-9a-f]{32}$")
        self.assertEqual((record["status"], record["stored_state"], record["revision"], record["disposition"]),
                         ("proposed", "proposed", 1, "false_positive"))
        self.assertEqual(record["issuer"], {"operator_id": self.issuer["operator_id"], "display_name": "Rita"})
        self.assertEqual(record["owner"], {"operator_id": self.viewer["operator_id"], "display_name": "Vera"})
        self.assertEqual(record["approver"], None)
        self.assertEqual(record["citations"][0]["evidence_ref"], "ev-1")
        self.assertTrue(record["citations"][0]["present"])

        view = self.finding_view().body
        self.assertEqual(view["suppression"], {"state": "none", "applicable": None, "subject_revision": 1})
        self.assertEqual([r["status"] for r in view["records"]], ["proposed"])

        approve = self.act(self.approver_browser, record["review_id"], "approve", 1)
        self.assertEqual(approve.status, 200, approve.body)
        approved = approve.body["review"]
        self.assertEqual((approved["status"], approved["revision"]), ("effective", 2))
        self.assertEqual(approved["approver"], {"operator_id": self.approver["operator_id"], "display_name": "Rob"})

        view = self.finding_view().body
        self.assertEqual(view["suppression"]["state"], "reviewed_false_positive")
        self.assertEqual(view["suppression"]["applicable"]["review_id"], record["review_id"])
        # Finding state, risk decision and technical verification are reported apart and unchanged.
        self.assertEqual(view["finding"]["status"], "active")
        self.assertEqual((view["decision"]["action_band"], view["decision"]["prioritization_excluded"]),
                         ("plan", False))
        self.assertEqual(view["verification"], {"state": "unknown", "last_recorded": None})
        self.assertEqual(self.authoritative(), before)

        history = self.history(record["review_id"]).body
        self.assertEqual([(e["action"], e["revision"], e["actor"]["operator_id"], e["actor_role"])
                          for e in history["items"]],
                         [("approved", 2, self.approver["operator_id"], "reviewer"),
                          ("proposed", 1, self.issuer["operator_id"], "reviewer")])
        self.assertEqual(history["items"][1]["snapshot"]["rationale"], RATIONALE)
        listed = self.viewer_browser.call("GET", self.path())
        self.assertEqual((listed.status, listed.body["total"], listed.body["items"][0]["status"]),
                         (200, 1, "effective"))

    def test_reject_revoke_and_review_recompute_the_applicable_decision(self) -> None:
        record = self.proposed()
        rejected = self.act(self.approver_browser, record["review_id"], "reject", 1, reason="Evidence is real")
        self.assertEqual((rejected.status, rejected.body["review"]["status"]), (200, "rejected"), rejected.body)
        self.assertEqual(self.act(self.approver_browser, record["review_id"], "approve", 2).code, "invalid_state")

        record = self.approved()
        review = self.act(self.issuer_browser, record["review_id"], "review", 2, note="Rechecked the banner",
                          review_by=self.window(review_days=60)["review_by"])
        self.assertEqual((review.status, review.body["review"]["revision"]), (200, 3), review.body)
        too_late = self.act(self.issuer_browser, record["review_id"], "review", 3, note="x",
                            review_by=self.window(review_days=91)["review_by"])
        self.assertEqual((too_late.status, too_late.code), (400, "invalid_window"))

        revoked = self.act(self.issuer_browser, record["review_id"], "revoke", 3, reason="Vendor fixed the banner")
        self.assertEqual((revoked.status, revoked.body["review"]["status"]), (200, "revoked"), revoked.body)
        self.assertEqual(revoked.body["review"]["closed_by"]["operator_id"], self.issuer["operator_id"])
        self.assertEqual(self.finding_view().body["suppression"]["state"], "none")
        again = self.act(self.issuer_browser, record["review_id"], "revoke", 4, reason="again")
        self.assertEqual((again.status, again.code), (409, "invalid_state"))
        actions = [e["action"] for e in self.history(record["review_id"]).body["items"]]
        self.assertEqual(actions, ["revoked", "reviewed", "approved", "proposed"])

    def test_only_the_issuer_amends_and_only_while_proposed(self) -> None:
        record = self.proposed()
        digest = record["subject_digest"]
        body = {"expected_subject_digest": digest, "rationale": RATIONALE + " Amended.",
                "owner_id": self.issuer["operator_id"],
                "citations": [{"evidence_ref": "ev-2", "evidence_type": "observation", "source": "collector"}],
                **self.window(10, 20)}
        other = self.act(self.approver_browser, record["review_id"], "amend", 1, **body)
        self.assertEqual((other.status, other.code), (403, "not_issuer"))
        amended = self.act(self.issuer_browser, record["review_id"], "amend", 1, **body)
        self.assertEqual(amended.status, 200, amended.body)
        self.assertEqual((amended.body["review"]["revision"], amended.body["review"]["citations"][0]["evidence_ref"]),
                         (2, "ev-2"))
        self.act(self.approver_browser, record["review_id"], "approve", 2)
        late = self.act(self.issuer_browser, record["review_id"], "amend", 3, **body)
        self.assertEqual((late.status, late.code), (409, "invalid_state"))


class AuthorizationTests(SuppressionReviewPostgresTests):
    def test_unauthorized_approvals_are_refused_and_change_nothing(self) -> None:
        record = self.proposed()
        review = record["review_id"]
        before = (self.review_rows(), self.event_rows())
        for browser in (self.viewer_browser, self.responder_browser):
            self.assertRefused(self.act(browser, review, "approve", 1), 403, "permission_denied")
        # Another site's reviewer: the site and the record are indistinguishable from unknown ones.
        self.assertRefused(self.act(self.foreign_browser, review, "approve", 1), 404, None)
        self.assertRefused(self.act(self.foreign_browser, review, "approve", 1, site="site-b"), 404, None)
        # The issuer never approves their own proposal.
        self.assertRefused(self.act(self.issuer_browser, review, "approve", 1), 403, "self_approval")
        # Approval needs recent authentication.
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE operator_sessions SET created_at = created_at - interval '10 minutes', "
                                    "authenticated_at = authenticated_at - interval '10 minutes' "
                                    "WHERE operator_id = :o"), {"o": self.approver["operator_id"]})
        self.assertRefused(self.act(self.approver_browser, review, "approve", 1), 403,
                           "recent_authentication_required")
        self.assertEqual((self.review_rows(), self.event_rows()), before)
        reasons = [(r["operator_id"], r["outcome"], r["reason"]) for r in self.refusals()]
        self.assertIn((self.issuer["operator_id"], "refused", "approve:self_approval"), reasons)
        self.assertIn((self.approver["operator_id"], "refused", "approve:recent_authentication_required"), reasons)

    def test_an_administrator_may_approve_but_not_self_approve(self) -> None:
        record = self.proposed()
        reply = self.act(self.root, record["review_id"], "approve", 1)
        self.assertEqual((reply.status, reply.body["review"]["approver"]["operator_id"]), (200, self.admin_id))
        # The administrator holds no site grant, so their name is not disclosed to the site.
        self.assertIsNone(reply.body["review"]["approver"]["display_name"])
        own = self.propose(self.root, F2, citations=[{"evidence_ref": "ev-3", "evidence_type": "observation",
                                                      "source": "collector"}])
        self.assertEqual(own.status, 200, own.body)
        self.assertRefused(self.act(self.root, own.body["review"]["review_id"], "approve", 1), 403, "self_approval")

    def test_missing_session_csrf_origin_or_idempotency_key_is_refused_before_any_write(self) -> None:
        self.assertRefused(self.browser().call("GET", self.path()), 401, "authentication_required")
        digest = self.preview(self.issuer_browser).body["subject_digest"]
        body = {"finding_id": F1, "expected_subject_digest": digest, "expected_revision": 0, "rationale": RATIONALE,
                "owner_id": self.viewer["operator_id"],
                "citations": [{"evidence_ref": "ev-1", "evidence_type": "observation", "source": "collector"}],
                **self.window()}
        # A well-formed body without a session (FastAPI validates bodies before any route runs).
        self.assertRefused(self.browser().call("POST", self.path(), body, headers={"Idempotency-Key": KEY}), 401,
                           "authentication_required")
        headers = {"Idempotency-Key": KEY}
        call = self.issuer_browser.call
        self.assertRefused(call("POST", self.path(), body, csrf=False, headers=headers), 403, "csrf_failed")
        self.assertRefused(call("POST", self.path(), body, csrf="0" * 64, headers=headers), 403, "csrf_failed")
        self.assertRefused(call("POST", self.path(), body, origin="https://evil.test", headers=headers), 403,
                           "csrf_failed")
        self.assertRefused(call("POST", self.path(), body), 400, "idempotency_key_required")
        self.assertRefused(call("POST", self.path(), body, headers={"Idempotency-Key": "short"}), 400,
                           "idempotency_key_required")
        for change in ({"issuer_id": self.approver["operator_id"]}, {"state": "approved"}, {"rationale": "short"},
                       {"citations": []}, {"expected_revision": "0"}, {"expires_at": "2027-01-01T00:00:00"}):
            reply = call("POST", self.path(), {**body, **change}, headers={"Idempotency-Key": self.key()})
            self.assertEqual(reply.status, 422, change)
            self.assertIn("no-store", reply.header("Cache-Control"))
        for query in ("limit=101", "offset=10001", "state=effective", "finding_id=x"):
            self.assertEqual(self.viewer_browser.call("GET", self.path(f"?{query}")).status, 422, query)
        self.assertEqual(self.review_rows(), [])

    def test_readers_need_findings_read_and_only_reviewers_preview(self) -> None:
        self.assertRefused(self.preview(self.viewer_browser), 403, "permission_denied")
        self.assertRefused(self.preview(self.responder_browser), 403, "permission_denied")
        self.assertEqual(self.finding_view(self.responder_browser).status, 200)

    def test_foreign_and_unknown_subjects_are_indistinguishable(self) -> None:
        record = self.proposed()
        unknown = self.preview(self.issuer_browser, UNKNOWN)
        foreign = self.preview(self.issuer_browser, FB)
        self.assertEqual((unknown.status, unknown.body), (foreign.status, foreign.body))
        self.assertRefused(foreign, 404, None)
        # A reviewer of site-b cannot see site-a's finding or record through either site.
        self.assertRefused(self.preview(self.foreign_browser, F1, "site-b"), 404, None)
        # A site the operator cannot read is unknown (404), never "exists but forbidden" (403).
        self.assertRefused(self.preview(self.foreign_browser, F1, "site-a"), 404, None)
        self.assertRefused(self.detail(record["review_id"], self.foreign_browser, "site-b"), 404, None)
        self.assertRefused(self.detail(record["review_id"], self.foreign_browser), 404, None)
        self.assertRefused(self.detail("srv_" + "0" * 32), 404, None)
        self.assertRefused(self.finding_view(self.viewer_browser, F1, "site-b"), 404, None)
        self.assertRefused(self.finding_view(self.viewer_browser, FB), 404, None)
        self.assertEqual(self.foreign_browser.call("GET", self.path(site="site-b")).body["total"], 0)
        # Proposing a foreign finding through one's own site is refused like an unknown one.
        reply = self.propose(self.issuer_browser, FB, digest="sha256:" + "0" * 64, revision=0)
        self.assertRefused(reply, 404, None)
        # Citing evidence that belongs to another finding is refused.
        cite = self.propose(self.issuer_browser, F2, citations=[{"evidence_ref": "ev-1", "evidence_type":
                                                                 "observation", "source": "collector"}])
        self.assertEqual((cite.status, cite.code), (409, "citation_missing"))

    def test_owners_must_be_active_operators_granted_on_the_site(self) -> None:
        for owner in (self.foreign["operator_id"], "opr_" + "0" * 32, self.admin_id):
            reply = self.propose(owner=owner)
            self.assertEqual((reply.status, reply.code), (409, "owner_ineligible"), owner)
        self.assertEqual(self.review_rows(), [])

    def test_store_writes_and_reads_recheck_the_live_grant_in_the_transaction(self) -> None:
        from app.operator_access import token_digest
        from app.suppression_review_contracts import SuppressionReviewError
        from app.suppression_review_store import SqlSuppressionReviewStore

        record = self.proposed()
        # A viewer's live session calling the store directly (bypassing the route gate) is still refused.
        session = self.rows("SELECT session_id FROM operator_sessions WHERE operator_id = :o AND revoked_at IS NULL",
                            o=self.viewer["operator_id"])[0]["session_id"]
        context = {"operator_id": self.viewer["operator_id"], "session_id": session, "administrator": False,
                   "site_id": "site-a", "token_digest": token_digest(self.viewer_browser.session_cookie)}
        with self.assertRaises(SuppressionReviewError) as caught:
            SqlSuppressionReviewStore(context).act(record["review_id"], "approve", {"expected_revision": 1},
                                                    "store-level-key-0001")
        self.assertEqual(caught.exception.status, 404)
        # After sign-out the same token reads nothing either.
        self.viewer_browser.call("POST", "/auth/logout", {})
        with self.assertRaises(SuppressionReviewError):
            SqlSuppressionReviewStore(context).detail(record["review_id"])
        self.assertEqual(self.review_rows()[0]["revision"], 1)

    def reviewer_context(self, who: dict[str, Any], browser: Any) -> dict[str, Any]:
        from app.operator_access import token_digest

        session = self.rows("SELECT session_id FROM operator_sessions WHERE operator_id = :o AND revoked_at IS NULL",
                            o=who["operator_id"])[0]["session_id"]
        return {"operator_id": who["operator_id"], "session_id": session, "administrator": False,
                "site_id": "site-a", "token_digest": token_digest(browser.session_cookie)}

    def test_a_grant_revoked_after_the_gate_refuses_the_write_in_the_transaction(self) -> None:
        from app.suppression_review_contracts import SuppressionReviewError
        from app.suppression_review_store import SqlSuppressionReviewStore

        record = self.proposed()
        context = self.reviewer_context(self.approver, self.approver_browser)  # captured while the gate would pass
        account = self.root.call("GET", f"/admin/operators/{self.approver['operator_id']}").body
        self.root.call("POST", f"/admin/operators/{self.approver['operator_id']}/site-grants/site-a/revoke",
                       {"expected_revision": account["revision"]})
        with self.assertRaises(SuppressionReviewError) as caught:
            SqlSuppressionReviewStore(context).act(record["review_id"], "approve", {"expected_revision": 1},
                                                    "store-level-key-0002")
        self.assertEqual(caught.exception.status, 404)
        self.assertEqual((self.review_rows()[0]["revision"], len(self.event_rows())), (1, 1))

    def test_a_context_that_no_longer_matches_the_live_session_is_refused(self) -> None:
        from app.suppression_review_contracts import SuppressionReviewError
        from app.suppression_review_store import SqlSuppressionReviewStore

        record = self.proposed()
        good = self.reviewer_context(self.approver, self.approver_browser)
        for change in ({"session_id": "ses_" + "0" * 32}, {"administrator": True},
                       {"operator_id": self.issuer["operator_id"]}):
            with self.assertRaises(SuppressionReviewError, msg=change) as caught:
                SqlSuppressionReviewStore({**good, **change}).act(record["review_id"], "approve",
                                                                   {"expected_revision": 1}, "store-level-key-0003")
            self.assertEqual(caught.exception.status, 404)
        self.assertEqual(self.review_rows()[0]["revision"], 1)

    def test_a_grant_revoke_waits_for_an_in_flight_write(self) -> None:
        record = self.proposed()
        approved, revoked = threading.Event(), threading.Event()
        replies: dict[str, Any] = {}
        account = self.root.call("GET", f"/admin/operators/{self.approver['operator_id']}").body

        def approve() -> None:
            replies["approve"] = self.act(self.approver_browser, record["review_id"], "approve", 1)
            approved.set()

        def revoke() -> None:
            replies["revoke"] = self.root.call(
                "POST", f"/admin/operators/{self.approver['operator_id']}/site-grants/site-a/revoke",
                {"expected_revision": account["revision"]})
            revoked.set()

        with self.database_engine.begin() as holder:
            holder.execute(text("SELECT 1 FROM suppression_review_subjects WHERE finding_id = :f FOR UPDATE"),
                           {"f": F1})
            first = threading.Thread(target=approve)
            first.start()
            time.sleep(1.0)  # the approval now holds the grant share lock and waits for the subject lock
            second = threading.Thread(target=revoke)
            second.start()
            time.sleep(1.0)
            self.assertFalse(approved.is_set())
            self.assertFalse(revoked.is_set(), "the grant revoke did not wait for the in-flight write")
        first.join(30)
        second.join(30)
        self.assertEqual(replies["approve"].status, 200, replies["approve"].body)
        self.assertIn(replies["revoke"].status, (200, 204), replies["revoke"].body)

    def test_a_revoked_grant_stops_reads_and_hides_the_name(self) -> None:
        record = self.approved()
        account = self.root.call("GET", f"/admin/operators/{self.approver['operator_id']}").body
        revoked = self.root.call("POST", f"/admin/operators/{self.approver['operator_id']}/site-grants/site-a/revoke",
                                 {"expected_revision": account["revision"]})
        self.assertIn(revoked.status, (200, 204), revoked.body)
        self.assertRefused(self.detail(record["review_id"], self.approver_browser), 404, None)
        shown = self.detail(record["review_id"]).body
        self.assertEqual(shown["approver"], {"operator_id": self.approver["operator_id"], "display_name": None})


class ScopeAndConflictTests(SuppressionReviewPostgresTests):
    def test_a_changed_finding_makes_preview_proposal_and_approval_stale(self) -> None:
        preview = self.preview(self.issuer_browser).body
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE findings SET rule_version = 2 WHERE finding_id = :f"), {"f": F1})
        stale = self.propose(digest=preview["subject_digest"], revision=0)
        self.assertEqual((stale.status, stale.code), (409, "subject_changed"))
        record = self.proposed()
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE findings SET reopen_count = 1 WHERE finding_id = :f"), {"f": F1})
        self.assertEqual(self.act(self.approver_browser, record["review_id"], "approve", 1).code, "subject_changed")
        shown = self.detail(record["review_id"]).body
        self.assertEqual((shown["status"], shown["status_reason"]), ("invalidated", "subject_changed"))

    def test_an_approved_record_whose_subject_changes_stops_applying(self) -> None:
        record = self.approved()
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE findings SET asset_id = 'asset-a2' WHERE finding_id = :f"), {"f": F1})
        view = self.finding_view().body
        self.assertEqual(view["suppression"]["state"], "none")
        self.assertEqual((view["records"][0]["status"], view["records"][0]["status_reason"]),
                         ("invalidated", "subject_changed"))
        # Revocation stays possible for an invalidated record.
        revoked = self.act(self.issuer_browser, record["review_id"], "revoke", 2, reason="Subject moved")
        self.assertEqual(revoked.status, 200, revoked.body)

    def test_removed_evidence_invalidates_but_citations_are_preserved(self) -> None:
        record = self.approved()
        with self.database_engine.begin() as connection:
            connection.execute(text("DELETE FROM finding_evidence WHERE finding_id = :f AND evidence_ref = 'ev-1'"),
                               {"f": F1})
        shown = self.detail(record["review_id"]).body
        self.assertEqual((shown["status"], shown["status_reason"]), ("invalidated", "citation_missing"))
        self.assertEqual((shown["citations"][0]["evidence_ref"], shown["citations"][0]["present"]), ("ev-1", False))
        self.assertIsNotNone(shown["citations"][0]["observed_at"])
        events = self.history(record["review_id"]).body["items"]
        self.assertEqual(events[-1]["snapshot"]["citations"][0]["evidence_ref"], "ev-1")
        self.assertEqual(self.finding_view().body["suppression"]["state"], "none")

    def test_native_admission_quarantines_same_site_reads_history_and_writes(self) -> None:
        allowed = self.proposed()
        before_preview = self.preview(self.issuer_browser, F2).body
        windows = self.window()
        historical = self.propose(finding=F2, key=KEY, digest=before_preview["subject_digest"], revision=0,
                                  citations=[{"evidence_ref": "ev-3", "evidence_type": "observation", "source": "collector"}],
                                  **windows)
        self.assertEqual(historical.status, 200, historical.body)
        blocked = historical.body["review"]["review_id"]
        # The ordinary same-site record remains eligible; the second is now an advisory-derived finding without
        # any admitted vulnerability match, which the existing native visibility predicate excludes.
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE findings SET rule_id = 'vulnerable-component' WHERE finding_id = :f"),
                               {"f": F2})
        immutable = (self.review_rows(), self.event_rows(), self.authoritative())
        self.assertEqual(self.preview(self.issuer_browser, F1).status, 200)
        self.assertEqual(self.detail(allowed["review_id"]).status, 200)
        for reply in (self.preview(self.issuer_browser, F2), self.finding_view(finding=F2), self.detail(blocked),
                      self.history(blocked), self.act(self.approver_browser, blocked, "approve", 1),
                      self.propose(finding=F2, digest=before_preview["subject_digest"], revision=0),
                      self.propose(finding=F2, key=KEY, digest=before_preview["subject_digest"], revision=0,
                                   citations=[{"evidence_ref": "ev-3", "evidence_type": "observation", "source": "collector"}],
                                   **windows)):
            self.assertRefused(reply, 404, None)
        visible = self.viewer_browser.call("GET", self.path()).body
        self.assertEqual(visible["total"], 1)
        self.assertEqual([r["review_id"] for r in visible["items"]], [allowed["review_id"]])
        hidden = self.viewer_browser.call("GET", self.path(f"?finding_id={F2}")).body
        self.assertEqual((hidden["total"], hidden["items"]), (0, []))
        self.assertEqual((self.review_rows(), self.event_rows(), self.authoritative()), immutable)

    def test_a_recorded_verified_outcome_is_not_current_technical_verification(self) -> None:
        work = "fwi_" + "2" * 32
        with self.database_engine.begin() as connection:
            connection.execute(text("""
                INSERT INTO finding_work_items (work_item_id, finding_id, site_id, work_status, revision,
                    created_principal, created_actor_label, created_at, updated_at)
                VALUES (:w, :f, 'site-a', 'done', 1, 'api-admin-token', 'Fixture', now(), now())
            """), {"w": work, "f": F1})
            connection.execute(text("""
                INSERT INTO finding_verification_history (work_item_id, finding_id, site_id, report_revision, sequence,
                    ruleset_version, verification_state, reason_codes, after_evidence_references, finding_status,
                    input_digest, evaluated_at, evaluation_run_id)
                VALUES (:w, :f, 'site-a', 1, 1, 'oaw.verification.rules.v1', 'verified', '["FIXTURE"]'::jsonb,
                    '[]'::jsonb, 'resolved', :digest, now() - interval '1 day', 'frun_supp')
            """), {"w": work, "f": F1, "digest": "a" * 64})
            connection.execute(text("UPDATE findings SET reopen_count = reopen_count + 1, evidence_freshness = 'stale' "
                                    "WHERE finding_id = :f"), {"f": F1})
        reply = self.finding_view()
        self.assertEqual(reply.status, 200, reply.body)
        self.assertEqual(reply.body["finding"]["status"], "active")
        self.assertEqual(reply.body["verification"]["state"], "unknown")
        self.assertEqual(reply.body["verification"]["last_recorded"]["state"], "verified")
        self.assertIsInstance(reply.body["verification"]["last_recorded"]["evaluated_at"], str)

    def test_a_deleted_finding_keeps_history_and_reads_as_invalidated(self) -> None:
        record = self.approved()
        with self.database_engine.begin() as connection:
            connection.execute(text("DELETE FROM findings WHERE finding_id = :f"), {"f": F1})
        shown = self.detail(record["review_id"]).body
        self.assertEqual((shown["status"], shown["status_reason"]), ("invalidated", "finding_missing"))
        self.assertEqual(len(self.history(record["review_id"]).body["items"]), 2)
        self.assertRefused(self.finding_view(), 404, None)

    def test_overlap_is_refused_until_the_live_record_lapses_then_it_is_superseded(self) -> None:
        record = self.proposed()
        overlap = self.propose(self.approver_browser)
        self.assertEqual((overlap.status, overlap.code), (409, "overlap_active"))
        self.act(self.approver_browser, record["review_id"], "approve", 1)
        self.assertEqual(self.propose(self.approver_browser).code, "overlap_active")
        preview = self.preview(self.approver_browser).body
        self.assertEqual((preview["proposal_allowed"], preview["live"]["review_id"]), (False, record["review_id"]))

        self.age(record["review_id"], days=91)
        view = self.finding_view().body
        self.assertEqual((view["suppression"]["state"], view["records"][0]["status"]), ("none", "expired"))
        self.assertEqual(self.act(self.issuer_browser, record["review_id"], "review", 2, note="x",
                                  review_by=self.window(1)["review_by"]).code, "invalid_state")
        replacement = self.propose(self.approver_browser)
        self.assertEqual(replacement.status, 200, replacement.body)
        old = self.detail(record["review_id"]).body
        self.assertEqual((old["status"], old["closed_by"]["operator_id"]), ("superseded", self.approver["operator_id"]))
        self.assertEqual(self.history(record["review_id"]).body["items"][0]["action"], "superseded")
        self.assertEqual(len(self.rows("SELECT 1 FROM suppression_reviews WHERE state IN ('proposed', 'approved')")), 1)

    def test_an_expired_proposal_cannot_be_approved(self) -> None:
        record = self.proposed()
        self.age(record["review_id"], days=91)
        self.assertEqual(self.act(self.approver_browser, record["review_id"], "approve", 1).code, "expired")

    def test_window_bounds_are_enforced_against_the_database_clock(self) -> None:
        for review_days, expiry_days in ((1, -1), (0, 30), (40, 30), (30, 366)):
            reply = self.propose(**self.window(review_days, expiry_days))
            self.assertEqual((reply.status, reply.code), (400, "invalid_window"), (review_days, expiry_days))
        self.assertEqual(self.review_rows(), [])

    def test_replay_returns_the_original_receipt_and_reused_keys_or_stale_revisions_conflict(self) -> None:
        first = self.propose(key=KEY)
        self.assertEqual((first.status, first.body["replayed"]), (200, False), first.body)
        replay = self.propose(key=KEY, digest=first.body["review"]["subject_digest"], revision=0,
                              **{k: first.body["review"][k] for k in ("review_by", "expires_at")})
        self.assertEqual((replay.status, replay.body["replayed"]), (200, True), replay.body)
        self.assertEqual(replay.body["review"]["review_id"], first.body["review"]["review_id"])
        reused = self.propose(
            key=KEY,
            rationale=RATIONALE + " changed",
        )
        self.assertEqual((reused.status, reused.code), (409, "idempotency_key_reused"))
        review = first.body["review"]["review_id"]
        stale = self.act(self.approver_browser, review, "approve", 2)
        self.assertEqual((stale.status, stale.code), (409, "revision_conflict"))
        self.assertEqual(self.propose(self.approver_browser, F2, revision=5).code, "revision_conflict")
        self.assertEqual((len(self.review_rows()), len(self.event_rows())), (1, 1))

    def test_concurrent_proposals_for_one_finding_leave_exactly_one_live_record(self) -> None:
        preview = self.preview(self.issuer_browser).body
        replies: list[Any] = [None, None]
        barrier = threading.Barrier(2)

        def run(index: int, browser: Any) -> None:
            barrier.wait()
            replies[index] = self.propose(browser, digest=preview["subject_digest"], revision=0)

        threads = [threading.Thread(target=run, args=(i, b)) for i, b in
                   enumerate((self.issuer_browser, self.approver_browser))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual(sorted(r.status for r in replies), [200, 409], [r.body for r in replies])
        self.assertIn([r.code for r in replies if r.status == 409][0], ("overlap_active", "revision_conflict"))
        self.assertEqual(len(self.review_rows()), 1)

    def test_the_subject_lock_serializes_writers(self) -> None:
        record = self.proposed()
        done = threading.Event()
        result: list[Any] = []

        def approve() -> None:
            result.append(self.act(self.approver_browser, record["review_id"], "approve", 1))
            done.set()

        with self.database_engine.begin() as holder:
            holder.execute(text("SELECT 1 FROM suppression_review_subjects WHERE finding_id = :f FOR UPDATE"),
                           {"f": F1})
            thread = threading.Thread(target=approve)
            thread.start()
            time.sleep(1.0)
            self.assertFalse(done.is_set(), "approval did not wait for the subject lock")
        thread.join(30)
        self.assertEqual(result[0].status, 200, result[0].body)

    def _approval_waits_past(self, record: dict[str, Any], deadline: Any) -> Any:
        """Hold the real PostgreSQL subject row lock until a deadline passes; prove the request entered the lock."""
        from unittest.mock import patch
        from app.suppression_review_store import SqlSuppressionReviewStore

        entered, done = threading.Event(), threading.Event()
        result: list[Any] = []
        original = SqlSuppressionReviewStore._lock_subject

        def signalled(store: Any, connection: Any, finding: str, at: Any) -> int:
            entered.set()
            return original(store, connection, finding, at)

        def approval() -> None:
            try:
                result.append(self.act(self.approver_browser, record["review_id"], "approve", 1))
            finally:
                done.set()

        with patch.object(SqlSuppressionReviewStore, "_lock_subject", signalled):
            with self.database_engine.begin() as holder:
                holder.execute(text("SELECT 1 FROM suppression_review_subjects WHERE finding_id = :f FOR UPDATE"), {"f": F1})
                thread = threading.Thread(target=approval)
                thread.start()
                self.assertTrue(entered.wait(10), "request did not reach the subject lock")
                self.assertLess(holder.execute(text("SELECT clock_timestamp()")).scalar_one(), deadline)
                while holder.execute(text("SELECT clock_timestamp()")).scalar_one() <= deadline:
                    self.assertFalse(done.is_set(), "approval did not wait for the subject lock")
                    time.sleep(0.05)
            thread.join(30)
            self.assertFalse(thread.is_alive())
        self.assertEqual(len(result), 1)
        return result[0]

    def test_waiting_approval_refuses_proposal_expired_during_subject_lock(self) -> None:
        record = self.proposed()
        with self.database_engine.begin() as connection:
            deadline = connection.execute(text("SELECT clock_timestamp() + interval '5 seconds'")).scalar_one()
            connection.execute(text("UPDATE suppression_reviews SET review_by = :review_by, expires_at = :deadline "
                                    "WHERE review_id = :r"), {"review_by": deadline - timedelta(seconds=1),
                                                             "deadline": deadline, "r": record["review_id"]})
        before = (self.review_rows(), self.event_rows())
        self.assertRefused(self._approval_waits_past(record, deadline), 409, "expired")
        self.assertEqual((self.review_rows(), self.event_rows()), before)

    def test_waiting_approval_refuses_recent_authentication_lapsed_during_subject_lock(self) -> None:
        from app.operator_access import RECENT_AUTHENTICATION
        record = self.proposed()
        with self.database_engine.begin() as connection:
            deadline = connection.execute(text("SELECT clock_timestamp() + interval '5 seconds'")).scalar_one()
            authenticated = deadline - RECENT_AUTHENTICATION
            connection.execute(text("UPDATE operator_sessions SET created_at = :auth, authenticated_at = :auth "
                                    "WHERE operator_id = :o"), {"auth": authenticated, "o": self.approver["operator_id"]})
        before = (self.review_rows(), self.event_rows())
        self.assertRefused(self._approval_waits_past(record, deadline), 403, "recent_authentication_required")
        self.assertEqual((self.review_rows(), self.event_rows()), before)

    def test_waiting_approval_refuses_hard_session_expired_during_subject_lock(self) -> None:
        record = self.proposed()
        with self.database_engine.begin() as connection:
            deadline = connection.execute(text("SELECT clock_timestamp() + interval '5 seconds'")).scalar_one()
            connection.execute(text("UPDATE operator_sessions SET expires_at = :deadline, idle_expires_at = :deadline "
                                    "WHERE operator_id = :o"), {"deadline": deadline, "o": self.approver["operator_id"]})
        before = (self.review_rows(), self.event_rows())
        self.assertRefused(self._approval_waits_past(record, deadline), 404, None)
        self.assertEqual((self.review_rows(), self.event_rows()), before)

    def test_the_subject_lock_rereads_the_revision_after_a_concurrent_writer_commits(self) -> None:
        record = self.proposed()
        self.assertEqual(self.act(self.approver_browser, record["review_id"], "reject", 1, reason="Not a false positive")
                         .status, 200)
        preview = self.preview(self.issuer_browser).body
        self.assertEqual(preview["subject_revision"], 2)
        done = threading.Event()
        result: list[Any] = []

        def propose() -> None:
            result.append(self.propose(digest=preview["subject_digest"], revision=2))
            done.set()

        with self.database_engine.begin() as holder:
            holder.execute(text("SELECT 1 FROM suppression_review_subjects WHERE finding_id = :f FOR UPDATE"),
                           {"f": F1})
            holder.execute(text("UPDATE suppression_review_subjects SET revision = revision + 1 WHERE finding_id = :f"),
                           {"f": F1})
            thread = threading.Thread(target=propose)
            thread.start()
            time.sleep(1.0)
            self.assertFalse(done.is_set())
        thread.join(30)
        # The proposal read the subject only after the concurrent writer committed, so it is stale.
        self.assertEqual((result[0].status, result[0].code), (409, "revision_conflict"), result[0].body)
        self.assertEqual([r["state"] for r in self.review_rows()], ["rejected"])

    def test_a_proposal_reads_live_records_only_after_the_subject_lock_is_released(self) -> None:
        record = self.proposed()
        preview = self.preview(self.issuer_browser).body
        done = threading.Event()
        result: list[Any] = []

        def propose() -> None:
            result.append(self.propose(self.approver_browser, digest=preview["subject_digest"],
                                       revision=preview["subject_revision"]))
            done.set()

        with self.database_engine.begin() as holder:
            # A concurrent writer holding the subject lock closes the live record before releasing it.
            holder.execute(text("SELECT 1 FROM suppression_review_subjects WHERE finding_id = :f FOR UPDATE"),
                           {"f": F1})
            holder.execute(text("UPDATE suppression_reviews SET state = 'rejected', revision = 2, closed_by = :a, "
                                "closed_at = now(), close_reason = 'Concurrent rejection' WHERE review_id = :r"),
                           {"a": self.approver["operator_id"], "r": record["review_id"]})
            thread = threading.Thread(target=propose)
            thread.start()
            time.sleep(1.0)
            self.assertFalse(done.is_set(), "the proposal did not wait for the subject lock")
        thread.join(30)
        # Serialized behind the lock, the proposal sees the closed record, so nothing overlaps.
        self.assertEqual(result[0].status, 200, result[0].body)
        self.assertEqual(sorted(r["state"] for r in self.review_rows()), ["proposed", "rejected"])

    def test_approval_refuses_removed_or_changed_cited_evidence(self) -> None:
        record = self.proposed()
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE finding_evidence SET summary = 'Package banner 9.9.9' "
                                    "WHERE finding_id = :f AND evidence_ref = 'ev-1'"), {"f": F1})
        changed = self.act(self.approver_browser, record["review_id"], "approve", 1)
        self.assertEqual((changed.status, changed.code), (409, "citation_changed"), changed.body)
        with self.database_engine.begin() as connection:
            connection.execute(text("DELETE FROM finding_evidence WHERE finding_id = :f AND evidence_ref = 'ev-1'"),
                               {"f": F1})
        missing = self.act(self.approver_browser, record["review_id"], "approve", 1)
        self.assertEqual((missing.status, missing.code), (409, "citation_missing"), missing.body)
        self.assertEqual([(r["state"], r["revision"]) for r in self.review_rows()], [("proposed", 1)])

    def test_a_failed_history_write_rolls_back_the_whole_change(self) -> None:
        with self.database_engine.begin() as connection:
            connection.exec_driver_sql("""
                CREATE FUNCTION test_fail() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN RAISE EXCEPTION 'injected'; END $$;
                CREATE TRIGGER test_fail BEFORE INSERT ON suppression_review_events
                    FOR EACH ROW EXECUTE FUNCTION test_fail();
            """)
        preview = self.preview(self.issuer_browser).body
        reply = self.propose(digest=preview["subject_digest"], revision=0)
        self.assertEqual(reply.status, 500)
        self.assertEqual(self.review_rows(), [])
        self.assertEqual(self.rows("SELECT * FROM suppression_review_subjects"), [])

    def set_revision(self, review: str, revision: int) -> None:
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE suppression_reviews SET revision = :v WHERE review_id = :r"),
                               {"v": revision, "r": review})

    def test_closing_transitions_always_fit_under_the_revision_cap(self) -> None:
        record = self.approved()
        self.set_revision(record["review_id"], 199)
        full = self.act(self.issuer_browser, record["review_id"], "review", 199, note="again",
                        review_by=self.window(40)["review_by"])
        self.assertEqual((full.status, full.code), (409, "history_full"))
        revoked = self.act(self.issuer_browser, record["review_id"], "revoke", 199, reason="Still revocable")
        self.assertEqual((revoked.status, revoked.body["review"]["revision"]), (200, 200), revoked.body)

    def test_a_lapsed_record_at_the_cap_is_still_superseded(self) -> None:
        record = self.approved()
        self.set_revision(record["review_id"], 199)
        self.age(record["review_id"], days=91)
        replacement = self.propose(self.approver_browser)
        self.assertEqual(replacement.status, 200, replacement.body)
        self.assertEqual(self.detail(record["review_id"]).body["revision"], 200)

    def test_changed_evidence_content_or_severity_stops_the_disposition_applying(self) -> None:
        record = self.approved()
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE finding_evidence SET summary = 'Package banner 9.9.9' "
                                    "WHERE finding_id = :f AND evidence_ref = 'ev-1'"), {"f": F1})
        shown = self.detail(record["review_id"]).body
        self.assertEqual((shown["status"], shown["status_reason"]), ("invalidated", "citation_changed"))
        self.assertEqual((shown["citations"][0]["present"], shown["citations"][0]["current"]), (True, False))
        self.assertEqual(self.finding_view().body["suppression"]["state"], "none")
        # A refresh that keeps the same content (new observation time) does not invalidate.
        other = self.approved_for_f2()
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE finding_evidence SET observed_at = now() + interval '1 hour', "
                                    "confidence = 0.5 WHERE finding_id = :f"), {"f": F2})
        self.assertEqual(self.detail(other["review_id"]).body["status"], "effective")
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE findings SET severity = 'critical' WHERE finding_id = :f"), {"f": F2})
        shown = self.detail(other["review_id"]).body
        self.assertEqual((shown["status"], shown["status_reason"]), ("invalidated", "subject_changed"))

    def approved_for_f2(self) -> dict[str, Any]:
        reply = self.propose(self.issuer_browser, F2, citations=[{"evidence_ref": "ev-3", "evidence_type":
                                                                  "observation", "source": "collector"}])
        self.assertEqual(reply.status, 200, reply.body)
        record = reply.body["review"]
        approve = self.act(self.approver_browser, record["review_id"], "approve", 1)
        self.assertEqual(approve.status, 200, approve.body)
        return approve.body["review"]

    def test_approval_rechecks_the_owner_and_the_review_date(self) -> None:
        record = self.proposed()
        account = self.root.call("GET", f"/admin/operators/{self.viewer['operator_id']}").body
        self.root.call("POST", f"/admin/operators/{self.viewer['operator_id']}/site-grants/site-a/revoke",
                       {"expected_revision": account["revision"]})
        self.assertEqual(self.act(self.approver_browser, record["review_id"], "approve", 1).code, "owner_ineligible")
        fresh = self.propose(self.issuer_browser, F2, owner=self.approver["operator_id"],
                             citations=[{"evidence_ref": "ev-3", "evidence_type": "observation",
                                         "source": "collector"}])
        self.assertEqual(fresh.status, 200, fresh.body)
        with self.database_engine.begin() as connection:
            connection.execute(text("UPDATE suppression_reviews SET issued_at = issued_at - interval '40 days', "
                                    "review_by = review_by - interval '40 days' WHERE review_id = :r"),
                               {"r": fresh.body["review"]["review_id"]})
        late = self.act(self.root, fresh.body["review"]["review_id"], "approve", 1)
        self.assertEqual((late.status, late.code), (400, "invalid_window"))

    def test_dot_segment_sites_are_refused(self) -> None:
        for site in ("..", "."):
            reply = self.viewer_browser.call("GET", f"/sites/{site}/suppression-reviews/finding?finding_id={F1}")
            self.assertIn(reply.status, (404, 422), site)

    def test_history_and_records_cannot_be_rewritten_or_deleted(self) -> None:
        record = self.approved()
        for sql in ("UPDATE suppression_review_events SET action = 'proposed'",
                    "DELETE FROM suppression_review_events", "TRUNCATE suppression_review_events",
                    "DELETE FROM suppression_reviews"):
            with self.assertRaises(Exception, msg=sql):
                with self.database_engine.begin() as connection:
                    connection.exec_driver_sql(sql)
        self.assertEqual(len(self.history(record["review_id"]).body["items"]), 2)


class RevisionReplayAndSiteIsolationTests(SuppressionReviewPostgresTests):
    """Stale revisions, idempotent replay and site scoping of receipts, through the real PostgreSQL path."""

    F2_CITATION = [{"evidence_ref": "ev-3", "evidence_type": "observation", "source": "collector"}]
    FB_CITATION = [{"evidence_ref": "ev-b", "evidence_type": "observation", "source": "collector"}]

    def lane_state(self) -> tuple[Any, ...]:
        return (self.review_rows(), self.event_rows(),
                self.rows("SELECT * FROM suppression_review_subjects ORDER BY site_id, finding_id"))

    def amendment(self, record: dict[str, Any]) -> dict[str, Any]:
        return {"expected_subject_digest": record["subject_digest"], "rationale": RATIONALE + " Amended.",
                "owner_id": self.viewer["operator_id"],
                "citations": [{"evidence_ref": "ev-2", "evidence_type": "observation", "source": "collector"}],
                **self.window(10, 20)}

    def test_every_action_refuses_a_stale_or_future_revision_and_writes_nothing(self) -> None:
        record = self.proposed()
        review = record["review_id"]
        before = self.lane_state()
        # A revision ahead of the stored one (and an amendment naming revision 0) conflicts.
        for browser, action, revision, fields in (
                (self.issuer_browser, "amend", 0, self.amendment(record)),
                (self.issuer_browser, "amend", 2, self.amendment(record)),
                (self.approver_browser, "approve", 2, {}),
                (self.approver_browser, "reject", 2, {"reason": "Evidence is real"})):
            reply = self.act(browser, review, action, revision, **fields)
            self.assertEqual((reply.status, reply.code), (409, "revision_conflict"), (action, revision, reply.body))
            self.assertIn("no-store", reply.header("Cache-Control"))
        # Approve and reject refuse revision 0 at the contract boundary.
        for action, fields in (("approve", {}), ("reject", {"reason": "Evidence is real"})):
            self.assertEqual(self.act(self.approver_browser, review, action, 0, **fields).status, 422, action)
        self.assertEqual(self.lane_state(), before)

        approved = self.act(self.approver_browser, review, "approve", 1)
        self.assertEqual((approved.status, approved.body["review"]["revision"]), (200, 2), approved.body)
        before = self.lane_state()
        # Every action naming the superseded revision 1 is refused as stale before any state check runs.
        review_fields = {"note": "Rechecked", "review_by": self.window(40)["review_by"]}
        for browser, action, revision, fields in (
                (self.issuer_browser, "amend", 1, self.amendment(record)),
                (self.approver_browser, "approve", 1, {}),
                (self.approver_browser, "reject", 1, {"reason": "Evidence is real"}),
                (self.issuer_browser, "review", 1, review_fields),
                (self.issuer_browser, "revoke", 1, {"reason": "Vendor fixed the banner"}),
                (self.issuer_browser, "review", 3, review_fields),
                (self.issuer_browser, "revoke", 3, {"reason": "Vendor fixed the banner"})):
            reply = self.act(browser, review, action, revision, **fields)
            self.assertEqual((reply.status, reply.code), (409, "revision_conflict"), (action, revision, reply.body))
        self.assertEqual(self.lane_state(), before)
        self.assertEqual(self.detail(review).body["status"], "effective")

    def test_a_preview_taken_before_a_closed_review_is_stale_but_other_findings_do_not_stale_it(self) -> None:
        preview = self.preview(self.issuer_browser).body
        self.assertEqual(preview["subject_revision"], 0)
        # Writes on another finding of the same site never advance this finding's subject revision.
        other = self.propose(finding=F2, citations=self.F2_CITATION)
        self.assertEqual(other.status, 200, other.body)
        self.assertEqual(self.act(self.approver_browser, other.body["review"]["review_id"], "approve", 1).status, 200)
        self.assertEqual(self.preview(self.issuer_browser).body["subject_revision"], 0)

        record = self.propose(digest=preview["subject_digest"], revision=0)
        self.assertEqual(record.status, 200, record.body)
        rejected = self.act(self.approver_browser, record.body["review"]["review_id"], "reject", 1,
                            reason="Evidence is real")
        self.assertEqual(rejected.status, 200, rejected.body)
        before = self.lane_state()
        # The finding itself is unchanged, so only the subject revision makes the old preview stale.
        for revision in (0, 1, 3):
            stale = self.propose(self.approver_browser, digest=preview["subject_digest"], revision=revision)
            self.assertEqual((stale.status, stale.code), (409, "revision_conflict"), (revision, stale.body))
        self.assertEqual(self.lane_state(), before)
        fresh = self.preview(self.approver_browser).body
        self.assertEqual((fresh["subject_revision"], fresh["subject_digest"]), (2, preview["subject_digest"]))
        self.assertEqual(self.propose(self.approver_browser, digest=fresh["subject_digest"], revision=2).status, 200)

    def test_an_action_replay_returns_the_original_receipt_after_the_record_moved_on(self) -> None:
        record = self.proposed()
        review = record["review_id"]
        first = self.act(self.approver_browser, review, "approve", 1, key=KEY)
        self.assertEqual((first.status, first.body["replayed"]), (200, False), first.body)
        revoked = self.act(self.issuer_browser, review, "revoke", 2, reason="Vendor fixed the banner")
        self.assertEqual((revoked.status, revoked.body["review"]["revision"]), (200, 3), revoked.body)
        before = self.lane_state()

        # The identical request answers with the original event, even though the revision it names is now stale.
        replay = self.act(self.approver_browser, review, "approve", 1, key=KEY)
        self.assertEqual((replay.status, replay.body["replayed"]), (200, True), replay.body)
        self.assertIn("no-store", replay.header("Cache-Control"))
        self.assertEqual(replay.body["event"], first.body["event"])
        self.assertEqual((replay.body["event"]["action"], replay.body["event"]["revision"]), ("approved", 2))
        # The receipt reports the record as it stands now; nothing is applied a second time.
        self.assertEqual((replay.body["review"]["status"], replay.body["review"]["revision"]), ("revoked", 3))
        self.assertEqual(self.lane_state(), before)

        # The same key with any different request, including a current revision, is refused and writes nothing.
        for action, revision, fields in (("approve", 3, {}), ("reject", 1, {"reason": "Evidence is real"})):
            reused = self.act(self.approver_browser, review, action, revision, key=KEY, **fields)
            self.assertEqual((reused.status, reused.code), (409, "idempotency_key_reused"), (action, reused.body))
        self.assertEqual(self.lane_state(), before)
        actions = [e["action"] for e in self.history(review).body["items"]]
        self.assertEqual(actions, ["revoked", "approved", "proposed"])

    def test_idempotency_keys_are_scoped_to_the_actor_and_the_site(self) -> None:
        issuer = self.propose(key=KEY)
        self.assertEqual((issuer.status, issuer.body["replayed"]), (200, False), issuer.body)
        # Another actor on the same site using the same key makes an independent request, not a replay.
        other = self.propose(self.approver_browser, F2, key=KEY, citations=self.F2_CITATION)
        self.assertEqual((other.status, other.body["replayed"]), (200, False), other.body)
        self.assertNotEqual(other.body["review"]["review_id"], issuer.body["review"]["review_id"])

        # The same actor and key on another granted site is also independent.
        self.grant(self.root, self.issuer["operator_id"], "site-b", "reviewer")
        foreign = self.propose(finding=FB, site="site-b", key=KEY, owner=self.foreign["operator_id"],
                               citations=self.FB_CITATION)
        self.assertEqual((foreign.status, foreign.body["replayed"]), (200, False), foreign.body)
        self.assertEqual(foreign.body["review"]["site_id"], "site-b")
        receipts = self.rows("SELECT site_id, actor_id, idempotency_digest FROM suppression_review_events "
                             "ORDER BY event_id")
        self.assertEqual(len({r["idempotency_digest"] for r in receipts}), 3)
        self.assertEqual([(r["site_id"], r["actor_id"]) for r in receipts],
                         [("site-a", self.issuer["operator_id"]), ("site-a", self.approver["operator_id"]),
                          ("site-b", self.issuer["operator_id"])])

        # Each receipt replays only on its own site, and still resolves to its own record.
        replay = self.propose(key=KEY, digest=issuer.body["review"]["subject_digest"], revision=0,
                              **{k: issuer.body["review"][k] for k in ("review_by", "expires_at")})
        self.assertEqual((replay.status, replay.body["replayed"]), (200, True), replay.body)
        self.assertEqual(replay.body["review"]["review_id"], issuer.body["review"]["review_id"])
        before = self.lane_state()
        through_b = self.propose(key=KEY, site="site-b", digest=issuer.body["review"]["subject_digest"], revision=0,
                                 **{k: issuer.body["review"][k] for k in ("review_by", "expires_at")})
        self.assertRefused(through_b, 404, None)
        self.assertEqual(self.lane_state(), before)

        # A record is reachable only through its own site, even for an operator granted on both.
        site_a_review = issuer.body["review"]["review_id"]
        for reply in (self.detail(site_a_review, self.issuer_browser, "site-b"),
                      self.issuer_browser.call("GET", self.path(f"/{site_a_review}/history", "site-b")),
                      self.act(self.issuer_browser, site_a_review, "reject", 1, site="site-b", reason="Wrong site"),
                      self.act(self.foreign_browser, foreign.body["review"]["review_id"], "approve", 1)):
            self.assertRefused(reply, 404, None)
        self.assertEqual(self.lane_state(), before)
        site_a = self.viewer_browser.call("GET", self.path()).body
        site_b = self.foreign_browser.call("GET", self.path(site="site-b")).body
        self.assertEqual({r["site_id"] for r in site_a["items"]}, {"site-a"})
        self.assertEqual((site_a["total"], site_b["total"]), (2, 1))
        self.assertEqual([r["review_id"] for r in site_b["items"]], [foreign.body["review"]["review_id"]])

    def test_a_replay_is_refused_once_the_actor_loses_the_site_grant(self) -> None:
        record = self.proposed()
        first = self.act(self.approver_browser, record["review_id"], "approve", 1, key=KEY)
        self.assertEqual(first.status, 200, first.body)
        account = self.root.call("GET", f"/admin/operators/{self.approver['operator_id']}").body
        revoked = self.root.call("POST", f"/admin/operators/{self.approver['operator_id']}/site-grants/site-a/revoke",
                                 {"expected_revision": account["revision"]})
        self.assertIn(revoked.status, (200, 204), revoked.body)
        before = self.lane_state()
        # The stored receipt is never disclosed to an actor who can no longer read the site.
        self.assertRefused(self.act(self.approver_browser, record["review_id"], "approve", 1, key=KEY), 404, None)
        self.assertEqual(self.lane_state(), before)


class MountedProductTests(SuppressionReviewPostgresTests):
    """The product application on the canonically migrated schema, end to end."""

    @staticmethod
    def cache(reply: Any) -> str | None:
        return {name.lower(): value for name, value in reply.headers}.get("cache-control")

    def test_the_canonical_runner_applied_and_verified_the_provisional_migration(self) -> None:
        from app.schema_migrations import MIGRATION_DIRECTORY, verify_database_schema

        ledger = self.rows("SELECT version, name, checksum FROM oaw_schema_migrations ORDER BY version")
        self.assertEqual([entry["version"] for entry in ledger], list(range(1, 32)))
        row = ledger[25]
        self.assertEqual((row["version"], row["name"]), (26, "suppression_review"))
        self.assertEqual(row["checksum"], hashlib.sha256((MIGRATION_DIRECTORY / MIGRATION).read_bytes()).hexdigest())
        self.assertEqual((ledger[26]["version"], ledger[26]["name"]), (27, "web_monitoring"))
        self.assertEqual((ledger[27]["version"], ledger[27]["name"]), (28, "source_retirement"))
        self.assertEqual((ledger[28]["version"], ledger[28]["name"]), (29, "license_policy"))
        self.assertEqual((ledger[29]["version"], ledger[29]["name"]), (30, "router_connectors"))
        self.assertEqual((ledger[30]["version"], ledger[30]["name"]), (31, "asset_guid"))
        # Every declared table, index and check matches what PostgreSQL holds, through the asset GUID migration 0031.
        self.assertEqual(verify_database_schema(self.database_engine).current_version, 31)

    def test_authenticated_refusals_are_no_store_and_each_site_sees_only_its_own_subjects(self) -> None:
        from app import suppression_review_contracts as c

        oversized = self.issuer_browser.call("POST", self.path(), {"rationale": "x" * c.MAX_DISPOSITION_BODY_BYTES})
        self.assertEqual((oversized.status, self.cache(oversized)), (413, "no-store"))
        unknown = self.issuer_browser.call("POST", self.path("/srv_" + "0" * 32 + "/delete"), {})
        self.assertEqual((unknown.status, self.cache(unknown)), (404, "no-store"))
        own = self.issuer_browser.call("GET", self.path(f"/finding?finding_id={F1}"))
        self.assertEqual((own.status, self.cache(own)), (200, "no-store"))
        # A reviewer granted only site-b reaches neither site-a nor site-a's finding through its own site.
        for path in (self.path(f"/finding?finding_id={F1}"), self.path(f"/finding?finding_id={F1}", "site-b")):
            refused = self.foreign_browser.call("GET", path)
            self.assertEqual((refused.status, self.cache(refused)), (404, "no-store"), path)
        self.assertEqual(self.rows("SELECT count(*) AS n FROM suppression_review_events")[0]["n"], 0)


# ----- synthetic seed for the real-API suppression review browser check ----------------------------------------------

L_BROWSER_SEED_CONTRACT = "oaw.l-suppression-review-browser-seed.v1"
L_BROWSER_SITE = "l-browser-a"
L_BROWSER_FOREIGN_SITE = "l-browser-b"
L_BROWSER_SITES = {L_BROWSER_SITE: "L browser site A", L_BROWSER_FOREIGN_SITE: "L browser site B"}
# role key -> (username, display name, site grant, site role). "unentitled" holds no site grant at all.
L_BROWSER_OPERATORS = {
    "reviewer": ("l-reviewer", "L browser reviewer", L_BROWSER_SITE, "reviewer"),
    "second_reviewer": ("l-second-reviewer", "L browser second reviewer", L_BROWSER_SITE, "reviewer"),
    "viewer": ("l-viewer", "L browser viewer", L_BROWSER_SITE, "viewer"),
    "responder": ("l-responder", "L browser responder", L_BROWSER_SITE, "responder"),
    "foreign": ("l-foreign", "L browser foreign reviewer", L_BROWSER_FOREIGN_SITE, "reviewer"),
    "unentitled": ("l-unentitled", "L browser unentitled", None, None),
}
L_BROWSER_FLAG = "OAW_L_SYNTHETIC_VALIDATION"
L_BROWSER_PASSWORD_FILE = "administrator-password"
L_BROWSER_FILES = ("manifest.json", "credentials.json")
L_BROWSER_RUN = "frun_l_browser"
L_BROWSER_RATIONALE = "The L browser detector misreads the synthetic build banner on this appliance."
# Ordinary non-advisory fixture observations (the SEED pattern above): one reviewable finding on the primary site and
# one on the foreign site, each with current evidence and a deterministic decision. Nothing is live data.
L_BROWSER_FINDINGS = {
    "primary": {"site_id": L_BROWSER_SITE, "asset_id": "l-browser-asset-a1", "title": "L browser synthetic build banner",
                "severity": "high", "evidence": (("l-ev-1", "observation", "collector", "L browser banner 1.2.3"),
                                                 ("l-ev-2", "observation", "collector", "L browser second observation"))},
    "foreign": {"site_id": L_BROWSER_FOREIGN_SITE, "asset_id": "l-browser-asset-b1",
                "title": "L browser foreign build banner", "severity": "high",
                "evidence": (("l-ev-b", "observation", "collector", "L browser foreign observation"),)},
}
L_BROWSER_DECISION = {"action_band": "plan", "prioritization_excluded": False}
# The authoritative rows a suppression review must never change: findings, evidence, risk decisions, assets,
# remediation work and technical verification.
L_BROWSER_AUTHORITATIVE = ("findings", "finding_evidence", "finding_decisions", "finding_decision_history",
                           "control_tower_assets", "finding_work_items", "finding_work_events",
                           "finding_verification_history", "finding_verification_baselines",
                           "finding_resolution_evidence")
_L_ORIGIN = re.compile(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})")
_L_DATABASE_HOST = "127.0.0.1"


def _l_finding_id(label: str) -> str:
    return "fnd_" + hashlib.sha256(f"{L_BROWSER_SEED_CONTRACT} finding {label}".encode()).hexdigest()[:32]


def _l_dedupe_key(label: str) -> str:
    """The seeded finding's dedupe key: the 68-character ``fdk_`` + SHA-256 form the finding contract requires.

    It hashes the same text as ``_l_finding_id``, so the product's ``finding_id_for_dedupe`` maps it back to the
    seeded finding id, as it does for every finding the engine writes.
    """
    return "fdk_" + hashlib.sha256(f"{L_BROWSER_SEED_CONTRACT} finding {label}".encode()).hexdigest()


L_BROWSER_UNKNOWN_FINDING = _l_finding_id("unknown")


class LBrowserSeedError(RuntimeError):
    """A refused or failed seed step; the message names the step and status only, never a body, value or secret."""


def l_browser_baseline(connection: Any) -> dict[str, dict[str, Any]]:
    """Row count and content digest of each authoritative table (whole table: the database is disposable)."""

    baseline: dict[str, dict[str, Any]] = {}
    for table in L_BROWSER_AUTHORITATIVE:
        if not re.fullmatch(r"[a-z_]+", table):
            raise LBrowserSeedError("unexpected table name")
        row = connection.execute(text(
            f"SELECT count(*) AS n, encode(sha256(convert_to(coalesce(string_agg(CAST(t AS text), E'\\n' "
            f"ORDER BY CAST(t AS text)), ''), 'UTF8')), 'hex') AS d FROM {table} t")).mappings().one()
        baseline[table] = {"rows": int(row["n"]), "sha256": row["d"]}
    return baseline


def seed_l_browser_dataset(engine: Any, api: Any, *, administrator: str, administrator_password: str,
                           passwords: Mapping[str, str], origin: str) -> dict[str, Any]:
    """Seed the suppression review browser records into a laboratory-declared database served by ``api``.

    Only the two sites and their fixture findings, evidence and decisions are inserted directly (the SEED pattern).
    Every operator, grant and password change goes through the real mounted routes with real sessions, CSRF and
    ``origin``, and every seed sign-in is signed out. No review is created. Returns a manifest of non-secret
    identifiers, evidence references, database-derived future dates and authoritative baselines; never a password.
    """

    from app.advisory_store import laboratory_declared

    if set(passwords) != set(L_BROWSER_OPERATORS):
        raise LBrowserSeedError("a password is needed for exactly each seeded operator")
    with engine.connect() as connection:
        if not laboratory_declared(connection):
            raise LBrowserSeedError("the database is not declared an isolated laboratory; nothing was seeded")

    def expect(reply: Any, status: int, step: str) -> Any:
        if reply.status != status:
            raise LBrowserSeedError(f"{step} answered {reply.status}, expected {status}")
        return reply.body

    admin = operators.Browser(api, origin=origin)
    session = expect(admin.login(administrator, administrator_password), 200, "administrator sign-in")
    if session.get("administrator") is not True or not session["account"].get("operator_id") \
            or session["account"].get("must_change_password"):
        raise LBrowserSeedError("the seeding account is not an active administrator")
    with engine.begin() as connection:
        for site_id, name in L_BROWSER_SITES.items():
            connection.execute(text("INSERT INTO sites (site_id, name) VALUES (:s, :n)"), {"s": site_id, "n": name})
        connection.execute(text("""
            INSERT INTO finding_evaluation_runs (run_id, trigger_type, ruleset_version, status, started_at)
            VALUES (:run, 'test', 'oaw.findings.v1', 'completed', now())
        """), {"run": L_BROWSER_RUN})
        for key, spec in L_BROWSER_FINDINGS.items():
            finding_id = _l_finding_id(key)
            connection.execute(text("""
                INSERT INTO findings (finding_id, dedupe_key, rule_id, rule_version, engine_version, category,
                    subject_type, site_id, asset_id, title, description, recommendation, severity, confidence, status,
                    evidence_freshness, first_seen_at, last_seen_at, evaluated_at, last_evaluation_run_id)
                VALUES (:f, :d, 'fixture-observation', 1, 'oaw.findings.v1', 'vulnerability', 'asset', :s, :a, :t,
                    'Synthetic L browser fixture observation', 'Synthetic fixture; no action', :sev, 0.9, 'active',
                    'fresh', now(), now(), now(), :run)
            """), {"f": finding_id, "d": _l_dedupe_key(key), "s": spec["site_id"], "a": spec["asset_id"],
                   "t": spec["title"], "sev": spec["severity"], "run": L_BROWSER_RUN})
            for ref, kind, source, summary in spec["evidence"]:
                connection.execute(text("""
                    INSERT INTO finding_evidence (finding_id, evidence_ref, evidence_type, source, observed_at,
                        freshness, confidence, summary)
                    VALUES (:f, :r, :k, :src, now(), 'fresh', 0.9, :summary)
                """), {"f": finding_id, "r": ref, "k": kind, "src": source, "summary": summary})
            connection.execute(text("""
                INSERT INTO finding_decisions (finding_id, site_id, schema_version, ruleset_version, decision_state,
                    decision_rule_id, action_band, urgency, severity, evidence_confidence, evidence_confidence_value,
                    evidence_freshness, exploitation_status, exposure_state, asset_importance, uncertainty_present,
                    verification_required, prioritization_excluded, reason_codes, evidence_references, input_digest,
                    finding_evaluated_at, evaluated_at, evaluation_run_id, revision)
                VALUES (:f, :s, 'oaw.decision.v1', 'oaw.decision.rules.v1', 'current', 'vulnerability-confirmed',
                    :band, 'scheduled', :sev, 'high', 0.95, 'fresh', 'unknown', 'unknown', 'unknown', FALSE, FALSE,
                    :excluded, '["VULNERABILITY_CONFIRMED"]'::jsonb, '[]'::jsonb, :digest, now(), now(), :run, 1)
            """), {"f": finding_id, "s": spec["site_id"], "band": L_BROWSER_DECISION["action_band"],
                   "sev": spec["severity"], "excluded": L_BROWSER_DECISION["prioritization_excluded"],
                   "digest": hashlib.sha256(f"{L_BROWSER_SEED_CONTRACT} decision {key}".encode()).hexdigest(),
                   "run": L_BROWSER_RUN})

    seen: dict[str, Any] = {"administrator": {"username": administrator,
                                              "operator_id": session["account"]["operator_id"], "administrator": True}}
    clients: dict[str, Any] = {}
    for key, (username, display, site_id, role) in L_BROWSER_OPERATORS.items():
        temporary = secrets.token_urlsafe(24)
        summary = expect(admin.call("POST", "/admin/operators", {
            "username": username, "display_name": display, "temporary_password": temporary,
            "administrator": False}), 201, f"create {key}")
        if site_id:
            summary = expect(admin.call("POST", f"/admin/operators/{summary['operator_id']}/site-grants",
                                        {"expected_revision": summary["revision"], "site_id": site_id, "role": role}),
                             200, f"grant {key}")
        client = operators.Browser(api, origin=origin)
        expect(client.login(username, temporary), 200, f"{key} first sign-in")
        expect(client.call("POST", "/auth/password", {"current_password": temporary, "new_password": passwords[key]}),
               200, f"{key} password change")
        seen[key] = {"username": username, "display_name": display, "operator_id": summary["operator_id"],
                     "site_id": site_id, "role": role}
        clients[key] = client
    for client in (admin, *clients.values()):
        expect(client.call("POST", "/auth/logout"), 204, "sign-out after seeding")

    with engine.connect() as connection:
        now = connection.execute(text("SELECT clock_timestamp()")).scalar_one().astimezone(timezone.utc)
        baseline = l_browser_baseline(connection)
    findings: dict[str, Any] = {
        key: {"finding_id": _l_finding_id(key), "site_id": spec["site_id"], "asset_id": spec["asset_id"],
              "title": spec["title"], "severity": spec["severity"], "status": "active",
              "evidence": [{"evidence_ref": ref, "evidence_type": kind, "source": source}
                           for ref, kind, source, _ in spec["evidence"]],
              "decision": dict(L_BROWSER_DECISION)}
        for key, spec in L_BROWSER_FINDINGS.items()}
    findings["unknown"] = {"finding_id": L_BROWSER_UNKNOWN_FINDING}
    return {
        "contract": L_BROWSER_SEED_CONTRACT,
        "synthetic": True,
        "api_base": api.base,
        "frontend_origin": origin,
        "sites": {"primary": L_BROWSER_SITE, "foreign": L_BROWSER_FOREIGN_SITE},
        "site_names": dict(L_BROWSER_SITES),
        "operators": seen,
        "findings": findings,
        # Dates (UTC days) from the database clock; the browser form submits the end of each day.
        "window": {"review_by": (now + timedelta(days=30)).date().isoformat(),
                   "expires_at": (now + timedelta(days=90)).date().isoformat()},
        "reviews": 0,
        "baseline": baseline,
    }


def _l_origin(value: str | None) -> str:
    match = _L_ORIGIN.fullmatch(value or "")
    if match is None or int(match[1]) > 65535:
        raise LBrowserSeedError("only an exact http://127.0.0.1:<port> origin is accepted, with no path, query or "
                                "credentials")
    return match[0]


def _l_owner_only(info: os.stat_result, mode: int) -> bool:
    return info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == mode


def _l_seed_directory(value: str | None) -> Path:
    if not hasattr(os, "geteuid"):
        raise LBrowserSeedError("the seed needs a POSIX owner-only seed directory")
    problem = "OAW_L_SEED_DIR must be an existing absolute owner-only (0700) directory that is not a link"
    if not value or not os.path.isabs(value) or os.path.normpath(value) != value:
        raise LBrowserSeedError(problem)
    try:
        info = os.lstat(value)
    except OSError:
        raise LBrowserSeedError(problem) from None
    if not stat.S_ISDIR(info.st_mode) or not _l_owner_only(info, 0o700) or os.path.realpath(value) != value:
        raise LBrowserSeedError(problem)
    return Path(value)


def _l_read_password(directory: Path) -> str:
    """The administrator password from a private regular file (0600, not a link); never echoed."""

    problem = "the administrator password must be a private (0600) regular file that is not a link"
    path = directory / L_BROWSER_PASSWORD_FILE
    try:
        info = os.lstat(path)
    except OSError:
        raise LBrowserSeedError(problem) from None
    if not stat.S_ISREG(info.st_mode) or not _l_owner_only(info, 0o600) or info.st_nlink != 1:
        raise LBrowserSeedError(problem)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            raise LBrowserSeedError(problem)
        data = os.read(descriptor, 4097)
    finally:
        os.close(descriptor)
    if len(data) > 4096:
        raise LBrowserSeedError("the administrator password file is too large")
    value = data.decode("utf-8")
    if value.endswith("\n"):
        value = value[:-1]
    if len(value) < 12 or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise LBrowserSeedError("the administrator password file must hold one line of at least 12 characters")
    return value


def _l_write_private(path: Path, value: Any) -> str:
    """Create one new private (0600) file; never replaces or follows anything."""

    data = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                         0o600)
    with os.fdopen(descriptor, "wb") as handle:
        if not _l_owner_only(os.fstat(handle.fileno()), 0o600):
            raise LBrowserSeedError("a seed output file is not private")
        handle.write(data)
    return hashlib.sha256(data).hexdigest()


def l_browser_standalone_seed(environ: Mapping[str, str] | None = None) -> int:
    """Seed a standalone validation backend for the real-API suppression review browser check.

    Needs ``OAW_L_SYNTHETIC_VALIDATION=1``; ``DATABASE_URL`` naming, on 127.0.0.1 and with no query options, the
    database the running backend serves: migrated, laboratory-declared, without sites, findings or reviews and
    holding only the administrator created by ``python -m app.operator_bootstrap``; ``OAW_L_API_BASE`` (that
    backend) and ``OAW_L_FRONTEND_ORIGIN`` (trusted by that backend), two different exact
    ``http://127.0.0.1:<port>`` origins; ``OAW_L_ADMINISTRATOR``; and ``OAW_L_SEED_DIR``, an absolute owner-only
    (0700) directory holding only the administrator password in a private (0600) ``administrator-password``.
    Writes private ``manifest.json`` and ``credentials.json`` there, never replacing a file, and prints only one
    pointer line (paths and the manifest digest). Returns 0; 2 when refused before any change; 1 when seeding failed
    part-way (discard that disposable database and seed directory). Run from ``backend``:
    ``python -c "import sys; from tests.test_suppression_review_postgres import l_browser_standalone_seed as s;
    sys.exit(s())"``.
    """

    from sqlalchemy import create_engine
    from sqlalchemy.engine import make_url
    from sqlalchemy.exc import ArgumentError, DBAPIError
    from sqlalchemy.pool import NullPool

    from app.advisory_store import laboratory_declared

    env = os.environ if environ is None else environ
    engine = None
    try:
        if env.get(L_BROWSER_FLAG) != "1":
            raise LBrowserSeedError(f"set {L_BROWSER_FLAG}=1 to seed a synthetic validation database")
        database = make_url(env.get("DATABASE_URL") or "")
        if database.get_backend_name() != "postgresql" or database.host != _L_DATABASE_HOST \
                or not database.database or database.query:
            raise LBrowserSeedError("DATABASE_URL must name a PostgreSQL database on 127.0.0.1 with no query options")
        api = _l_origin(env.get("OAW_L_API_BASE"))
        origin = _l_origin(env.get("OAW_L_FRONTEND_ORIGIN"))
        if origin == api:
            raise LBrowserSeedError("the frontend origin must differ from the API origin")
        administrator = env.get("OAW_L_ADMINISTRATOR") or ""
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,63}", administrator):
            raise LBrowserSeedError("OAW_L_ADMINISTRATOR must name the bootstrap administrator")
        directory = _l_seed_directory(env.get("OAW_L_SEED_DIR"))
        names = sorted(os.listdir(directory))
        if any(name in names for name in L_BROWSER_FILES):
            raise LBrowserSeedError("seed output already exists; use a new seed directory")
        if names != [L_BROWSER_PASSWORD_FILE]:
            raise LBrowserSeedError("the seed directory must hold only the administrator password")
        administrator_password = _l_read_password(directory)
        engine = create_engine(database, poolclass=NullPool)
        with engine.connect() as connection:
            if not laboratory_declared(connection):
                raise LBrowserSeedError("the database is not declared an isolated laboratory")
            if connection.execute(text("SELECT current_database()")).scalar_one() != database.database:
                raise LBrowserSeedError("the connection reached a different database")
            if connection.execute(text("SELECT count(*) FROM sites")).scalar_one():
                raise LBrowserSeedError("the database already holds sites; seed a new empty laboratory database")
            accounts = connection.execute(text(
                "SELECT username, administrator, status, must_change_password FROM operator_accounts")).all()
            if [tuple(row) for row in accounts] != [(administrator, True, "active", False)]:
                raise LBrowserSeedError("the database must hold only the named bootstrap administrator")
            if any(connection.execute(text(f"SELECT count(*) FROM {table}")).scalar_one()
                   for table in ("findings", "suppression_reviews", "suppression_review_events")):
                raise LBrowserSeedError("the database already holds findings or suppression reviews")
    except (LBrowserSeedError, OSError, ValueError, ArgumentError, DBAPIError) as exc:
        if engine is not None:
            engine.dispose()
        message = str(exc) if isinstance(exc, LBrowserSeedError) else "the seed configuration is unusable"
        print(f"L browser seed refused: {message}; nothing was changed", file=sys.stderr)
        return 2
    passwords = {key: secrets.token_urlsafe(24) for key in L_BROWSER_OPERATORS}
    try:
        manifest = seed_l_browser_dataset(engine, SimpleNamespace(base=api), administrator=administrator,
                                          administrator_password=administrator_password, passwords=passwords,
                                          origin=origin)
    except Exception as exc:  # noqa: BLE001 - only the type or the fixed step message is reported
        message = str(exc) if isinstance(exc, LBrowserSeedError) else type(exc).__name__
        print(f"L browser seed failed part-way: {message}; discard this disposable database and seed directory",
              file=sys.stderr)
        return 1
    finally:
        engine.dispose()
    credentials = {"administrator": {"username": administrator, "password": administrator_password}}
    credentials.update({key: {"username": L_BROWSER_OPERATORS[key][0], "password": passwords[key]}
                        for key in L_BROWSER_OPERATORS})
    try:
        manifest_digest = _l_write_private(directory / "manifest.json", manifest)
        _l_write_private(directory / "credentials.json", credentials)
        if not _l_owner_only(os.lstat(directory), 0o700):
            raise LBrowserSeedError("the seed directory is no longer private")
    except (LBrowserSeedError, OSError) as exc:
        message = str(exc) if isinstance(exc, LBrowserSeedError) else type(exc).__name__
        print(f"L browser seed failed part-way: {message}; discard this disposable database and seed directory",
              file=sys.stderr)
        return 1
    print(json.dumps({"result": "seeded", "contract": L_BROWSER_SEED_CONTRACT,
                      "manifest": str(directory / "manifest.json"), "manifest_sha256": manifest_digest,
                      "credentials": str(directory / "credentials.json")}))
    return 0


class SuppressionReviewBrowserSeedTests(unittest.TestCase):
    """The standalone real-API suppression review browser seed, run end to end against the mounted application.

    Composes the operator fixture (its own disposable, laboratory-declared database) without inheriting any suite.
    Pins the refusals, the seeded records, the product role matrix and the server answers ``workspaces.browser.mjs``
    relies on with ``OAW_L_REAL_API=1``.
    """

    def setUp(self) -> None:
        if not operators.ENABLED:
            self.skipTest("requires isolated disposable operator PostgreSQL")
        self.pg = operators.OperatorAccessPostgresTests()
        self.addCleanup(self.pg.doCleanups)
        self.pg.setUp()
        self.addCleanup(self.pg.tearDown)
        if self.pg.database_engine.url.host != _L_DATABASE_HOST:
            self.skipTest("the browser seed accepts only a disposable server on 127.0.0.1")

    def refused(self, reply: Any, status: int, code: str | None, label: str) -> None:
        self.assertEqual((reply.status, reply.code), (status, code), label)
        self.assertIn("no-store", reply.header("Cache-Control") or "", label)

    def test_l_browser_seed_contract(self) -> None:
        from sqlalchemy.engine import make_url

        from app import operator_access as oa
        from app.advisory_store import laboratory_declared

        pg, rows = self.pg, self.pg.rows

        # Zero-site start: only this fixture's own freshly created database, holding exactly the fixture's default
        # site-a and site-b with no dependent records, loses those two rows.
        self.assertRegex(pg.database_name, operators.DATABASE_NAME)
        self.assertEqual(rows("SELECT current_database() AS name"), [{"name": pg.database_name}])
        with pg.database_engine.connect() as connection:
            self.assertTrue(laboratory_declared(connection))
        self.assertEqual(rows("SELECT site_id, name FROM sites ORDER BY site_id"),
                         [{"site_id": "site-a", "name": "Site A"}, {"site_id": "site-b", "name": "Site B"}])
        self.assertEqual(rows("SELECT username, administrator FROM operator_accounts"),
                         [{"username": "admin", "administrator": True}])
        references = rows("""
            SELECT c.conrelid::regclass::text AS tbl, a.attname AS col FROM pg_constraint c
            JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = ANY (c.conkey)
            WHERE c.contype = 'f' AND c.confrelid = 'sites'::regclass ORDER BY 1, 2
        """)
        quote = pg.database_engine.dialect.identifier_preparer.quote
        with pg.database_engine.connect() as connection:
            for reference in references:
                dependents = connection.execute(text(
                    f"SELECT count(*) FROM {reference['tbl']} WHERE {quote(reference['col'])} IN ('site-a', 'site-b')"
                )).scalar_one()
                self.assertEqual(dependents, 0, reference)
            for table in ("findings", "finding_evidence", "finding_decisions", "control_tower_assets",
                          "operator_site_grants", "suppression_reviews", "suppression_review_events"):
                self.assertEqual(connection.execute(text(f"SELECT count(*) FROM {table}")).scalar_one(), 0, table)
        with pg.database_engine.begin() as connection:
            removed = connection.execute(text("DELETE FROM sites WHERE site_id IN ('site-a', 'site-b')")).rowcount
        self.assertEqual(removed, 2)
        self.assertEqual(rows("SELECT count(*) AS n FROM sites"), [{"n": 0}])

        # Rotate the shared synthetic bootstrap credential through the mounted route to a fresh local secret; only
        # that secret is ever written to the seed directory.
        administrator_password = secrets.token_urlsafe(32)
        rotation = pg.admin()
        changed = rotation.call("POST", "/auth/password", {"current_password": operators.ADMIN_PASSWORD,
                                                           "new_password": administrator_password})
        self.assertEqual(changed.status, 200)
        self.assertEqual(rotation.call("POST", "/auth/logout").status, 204)
        self.assertFalse(administrator_password == operators.ADMIN_PASSWORD)

        server_port = int(pg.server.base.rsplit(":", 1)[1])
        frontend = f"http://127.0.0.1:{3315 if server_port != 3315 else 3316}"
        trusted = patch.dict(os.environ, {oa.TRUSTED_ORIGINS_ENV: f"{operators.ORIGIN},{frontend}"})
        trusted.start()
        self.addCleanup(trusted.stop)

        scratch = tempfile.TemporaryDirectory(prefix="oaw-l-seed-")
        self.addCleanup(scratch.cleanup)
        root = Path(os.path.realpath(scratch.name))
        self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)

        def private_file(path: Path, data: str) -> None:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(data)
            self.assertEqual(stat.S_IMODE(os.lstat(path).st_mode), 0o600)

        def seed_dir(name: str, *, directory_mode: int = 0o700, password_mode: int = 0o600,
                     password: bool = True) -> Path:
            directory = root / name
            directory.mkdir(mode=0o700)
            if password:
                private_file(directory / L_BROWSER_PASSWORD_FILE, administrator_password + "\n")
                os.chmod(directory / L_BROWSER_PASSWORD_FILE, password_mode)
            os.chmod(directory, directory_mode)
            return directory

        database_url = pg.database_engine.url.render_as_string(hide_password=False)
        first = seed_dir("first")
        env = {L_BROWSER_FLAG: "1", "DATABASE_URL": database_url, "OAW_L_API_BASE": pg.server.base,
               "OAW_L_FRONTEND_ORIGIN": frontend, "OAW_L_ADMINISTRATOR": "admin", "OAW_L_SEED_DIR": str(first)}

        def standalone(overrides: Mapping[str, str | None]) -> tuple[int, str, str]:
            merged = dict(env)
            for name, value in overrides.items():
                if value is None:
                    merged.pop(name, None)
                else:
                    merged[name] = value
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = l_browser_standalone_seed(merged)
            return code, out.getvalue(), err.getvalue()

        def state() -> list[Any]:
            return [rows("SELECT site_id FROM sites ORDER BY site_id"),
                    rows("SELECT operator_id, username, revision FROM operator_accounts ORDER BY operator_id"),
                    rows("SELECT count(*) AS n FROM operator_sessions"),
                    rows("SELECT count(*) AS n FROM operator_site_grants"),
                    rows("SELECT count(*) AS n FROM findings"),
                    rows("SELECT count(*) AS n FROM suppression_reviews")]

        before = state()

        def unchanged(label: str) -> None:
            self.assertEqual(state(), before, label)
            self.assertEqual(sorted(os.listdir(first)), [L_BROWSER_PASSWORD_FILE], label)

        def assert_refused(label: str, overrides: Mapping[str, str | None], reason: str | None = None) -> None:
            code, out, err = standalone(overrides)
            self.assertEqual((code, out), (2, ""), label)
            self.assertIn("nothing was changed", err, label)
            if reason:
                self.assertIn(reason, err, label)
            self.assertFalse(administrator_password in err, label)
            unchanged(label)

        # An undeclared database is refused before any change; the fixture's own declaration is then restored.
        with pg.admin_engine.connect() as connection:
            connection.exec_driver_sql(f'ALTER DATABASE "{pg.database_name}" RESET openassetwatch.isolation')
        assert_refused("undeclared-laboratory", {}, "not declared an isolated laboratory")
        with pg.admin_engine.connect() as connection:
            connection.exec_driver_sql(
                f"ALTER DATABASE \"{pg.database_name}\" SET openassetwatch.isolation = 'isolated-laboratory'")
        with pg.database_engine.connect() as connection:
            self.assertTrue(laboratory_declared(connection))

        # SQLAlchemy URL.set() ignores database=None, so the missing-database URL is built with _replace and both
        # its parsed and its serialized forms are proven to carry no database.
        parsed = make_url(database_url)
        self.assertEqual(parsed.set(database=None).database, pg.database_name)
        missing = parsed._replace(database=None)
        self.assertIsNone(missing.database)
        missing_text = missing.render_as_string(hide_password=False)
        self.assertIsNone(make_url(missing_text).database)
        self.assertNotIn(pg.database_name, missing_text)

        port = str(server_port)
        extra = seed_dir("extra")
        private_file(extra / "unexpected.txt", "synthetic\n")
        linked_directory = root / "linked-directory"
        os.symlink(first, linked_directory)
        linked_password = seed_dir("linked-password", password=False)
        os.symlink(first / L_BROWSER_PASSWORD_FILE, linked_password / L_BROWSER_PASSWORD_FILE)
        prior = seed_dir("prior")
        private_file(prior / "manifest.json", "{}\n")
        cases: list[tuple[str, dict[str, str | None], str | None]] = [
            ("flag-unset", {L_BROWSER_FLAG: None}, L_BROWSER_FLAG),
            ("flag-zero", {L_BROWSER_FLAG: "0"}, L_BROWSER_FLAG),
            ("flag-word", {L_BROWSER_FLAG: "true"}, L_BROWSER_FLAG),
            ("database-unset", {"DATABASE_URL": None}, None),
            ("database-nonloopback", {"DATABASE_URL": parsed.set(host="db.invalid").render_as_string(
                hide_password=False)}, "DATABASE_URL"),
            ("database-loopback-name", {"DATABASE_URL": parsed.set(host="localhost").render_as_string(
                hide_password=False)}, "DATABASE_URL"),
            ("database-missing-name", {"DATABASE_URL": missing_text}, "DATABASE_URL"),
            ("database-query-host-override", {"DATABASE_URL": parsed.update_query_dict(
                {"host": "db.invalid"}).render_as_string(hide_password=False)}, "DATABASE_URL"),
            ("database-query-options", {"DATABASE_URL": parsed.update_query_dict(
                {"options": "-csearch_path=public"}).render_as_string(hide_password=False)}, "DATABASE_URL"),
            ("database-not-postgresql", {"DATABASE_URL": parsed.set(drivername="mysql+pymysql").render_as_string(
                hide_password=False)}, "DATABASE_URL"),
            ("api-unset", {"OAW_L_API_BASE": None}, "origin"),
            ("api-nonloopback", {"OAW_L_API_BASE": "http://192.0.2.1:8000"}, "origin"),
            ("api-loopback-name", {"OAW_L_API_BASE": f"http://localhost:{port}"}, "origin"),
            ("api-https", {"OAW_L_API_BASE": f"https://127.0.0.1:{port}"}, "origin"),
            ("api-no-port", {"OAW_L_API_BASE": "http://127.0.0.1"}, "origin"),
            ("api-path", {"OAW_L_API_BASE": pg.server.base + "/api"}, "origin"),
            ("api-trailing-slash", {"OAW_L_API_BASE": pg.server.base + "/"}, "origin"),
            ("api-query", {"OAW_L_API_BASE": pg.server.base + "?x=1"}, "origin"),
            ("api-credentials", {"OAW_L_API_BASE": f"http://synthetic:synthetic@127.0.0.1:{port}"}, "origin"),
            ("frontend-unset", {"OAW_L_FRONTEND_ORIGIN": None}, "origin"),
            ("frontend-equals-api", {"OAW_L_FRONTEND_ORIGIN": pg.server.base}, "must differ"),
            ("frontend-https", {"OAW_L_FRONTEND_ORIGIN": operators.ORIGIN}, "origin"),
            ("frontend-path", {"OAW_L_FRONTEND_ORIGIN": frontend + "/suppression-review"}, "origin"),
            ("frontend-fragment", {"OAW_L_FRONTEND_ORIGIN": frontend + "#x"}, "origin"),
            ("administrator-unset", {"OAW_L_ADMINISTRATOR": None}, "OAW_L_ADMINISTRATOR"),
            ("administrator-empty", {"OAW_L_ADMINISTRATOR": ""}, "OAW_L_ADMINISTRATOR"),
            ("administrator-unknown", {"OAW_L_ADMINISTRATOR": "someone-else"}, "only the named bootstrap"),
            ("seed-dir-unset", {"OAW_L_SEED_DIR": None}, "OAW_L_SEED_DIR"),
            ("seed-dir-relative", {"OAW_L_SEED_DIR": "relative"}, "OAW_L_SEED_DIR"),
            ("seed-dir-missing", {"OAW_L_SEED_DIR": str(root / "missing")}, "OAW_L_SEED_DIR"),
            ("seed-dir-not-normalized", {"OAW_L_SEED_DIR": str(first) + "/."}, "OAW_L_SEED_DIR"),
            ("seed-dir-permissive", {"OAW_L_SEED_DIR": str(seed_dir("permissive", directory_mode=0o750))},
             "OAW_L_SEED_DIR"),
            ("seed-dir-link", {"OAW_L_SEED_DIR": str(linked_directory)}, "OAW_L_SEED_DIR"),
            ("seed-dir-extra-file", {"OAW_L_SEED_DIR": str(extra)}, "only the administrator password"),
            ("password-missing", {"OAW_L_SEED_DIR": str(seed_dir("empty", password=False))},
             "only the administrator password"),
            ("password-permissive", {"OAW_L_SEED_DIR": str(seed_dir("readable", password_mode=0o640))},
             "private (0600)"),
            ("password-link", {"OAW_L_SEED_DIR": str(linked_password)}, "private (0600)"),
            ("prior-output", {"OAW_L_SEED_DIR": str(prior)}, "seed output already exists"),
        ]
        self.assertEqual(len({label for label, _, _ in cases}), len(cases))
        for label, overrides, reason in cases:
            with self.subTest(refused=label):
                assert_refused(label, overrides, reason)
        for directory in (extra, linked_password, prior):
            self.assertFalse({"credentials.json"} & set(os.listdir(directory)))

        # The seed itself, end to end.
        code, out, err = standalone({})
        self.assertEqual(code, 0, err)
        self.assertNotIn("L browser seed", err)
        manifest_path, credentials_path = first / "manifest.json", first / "credentials.json"
        manifest_bytes = manifest_path.read_bytes()
        self.assertEqual(out.count("\n"), 1)
        self.assertEqual(json.loads(out), {"result": "seeded", "contract": L_BROWSER_SEED_CONTRACT,
                                           "manifest": str(manifest_path),
                                           "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                                           "credentials": str(credentials_path)})
        self.assertEqual(sorted(os.listdir(first)), sorted([L_BROWSER_PASSWORD_FILE, *L_BROWSER_FILES]))
        self.assertTrue(_l_owner_only(os.lstat(first), 0o700))
        for path in (first / L_BROWSER_PASSWORD_FILE, manifest_path, credentials_path):
            info = os.lstat(path)
            self.assertTrue(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and _l_owner_only(info, 0o600),
                            path.name)
        credentials = json.loads(credentials_path.read_text("utf-8"))
        self.assertEqual({key: sorted(entry) for key, entry in credentials.items()},
                         {key: ["password", "username"] for key in ("administrator", *L_BROWSER_OPERATORS)})
        self.assertEqual({key: entry["username"] for key, entry in credentials.items()},
                         {"administrator": "admin", **{key: v[0] for key, v in L_BROWSER_OPERATORS.items()}})
        self.assertTrue(credentials["administrator"]["password"] == administrator_password)
        generated = [credentials[key]["password"] for key in L_BROWSER_OPERATORS]
        self.assertEqual(len(set(generated)), len(generated))
        manifest_text = manifest_bytes.decode("utf-8")
        for secret in (*generated, administrator_password, operators.ADMIN_PASSWORD):
            self.assertTrue(len(secret) >= 12)
            self.assertFalse(secret in out or secret in err, "a credential appeared on the output")
            self.assertFalse(secret in manifest_text, "a credential appeared in the manifest")
        for secret in generated:
            self.assertFalse(secret == administrator_password, "a generated credential repeats another")

        # Seeding twice is refused before any change: the same output files, or the seeded sites, already exist.
        code, out, err = standalone({})
        self.assertEqual((code, out), (2, ""))
        self.assertIn("seed output already exists", err)
        second = seed_dir("second")
        code, out, err = standalone({"OAW_L_SEED_DIR": str(second)})
        self.assertEqual((code, out), (2, ""))
        self.assertIn("already holds sites", err)
        self.assertEqual(sorted(os.listdir(second)), [L_BROWSER_PASSWORD_FILE])

        # The database holds exactly the seeded accounts, grants, sites and fixture records; no review exists and
        # no seed sign-in is left open.
        accounts = {row["username"]: row for row in rows(
            "SELECT operator_id, username, display_name, status, administrator, must_change_password "
            "FROM operator_accounts")}
        self.assertEqual(set(accounts), {"admin", *(v[0] for v in L_BROWSER_OPERATORS.values())})
        ids = {"administrator": pg.admin_id}
        for key, (username, display, _, _) in L_BROWSER_OPERATORS.items():
            row = accounts[username]
            self.assertEqual((row["display_name"], row["status"], row["administrator"], row["must_change_password"]),
                             (display, "active", False, False), username)
            ids[key] = row["operator_id"]
        self.assertEqual(len(set(ids.values())), 7)
        self.assertEqual(rows("SELECT operator_id, site_id, role FROM operator_site_grants "
                              "ORDER BY site_id, role, operator_id"),
                         sorted(({"operator_id": ids[key], "site_id": site, "role": role}
                                 for key, (_, _, site, role) in L_BROWSER_OPERATORS.items() if site),
                                key=lambda g: (g["site_id"], g["role"], g["operator_id"])))
        self.assertEqual(rows("SELECT site_id, name FROM sites ORDER BY site_id"),
                         [{"site_id": k, "name": v} for k, v in sorted(L_BROWSER_SITES.items())])
        self.assertEqual(rows("SELECT finding_id, site_id, asset_id, title, severity, status, rule_id FROM findings "
                              "ORDER BY finding_id"),
                         sorted(({"finding_id": _l_finding_id(key), "site_id": spec["site_id"],
                                  "asset_id": spec["asset_id"], "title": spec["title"], "severity": spec["severity"],
                                  "status": "active", "rule_id": "fixture-observation"}
                                 for key, spec in L_BROWSER_FINDINGS.items()), key=lambda f: f["finding_id"]))
        self.assertEqual(rows("SELECT finding_id, evidence_ref, evidence_type, source, summary FROM finding_evidence "
                              "ORDER BY finding_id, evidence_ref"),
                         sorted(({"finding_id": _l_finding_id(key), "evidence_ref": ref, "evidence_type": kind,
                                  "source": source, "summary": summary}
                                 for key, spec in L_BROWSER_FINDINGS.items()
                                 for ref, kind, source, summary in spec["evidence"]),
                                key=lambda e: (e["finding_id"], e["evidence_ref"])))
        self.assertEqual(rows("SELECT finding_id, site_id, action_band, prioritization_excluded FROM finding_decisions "
                              "ORDER BY finding_id"),
                         sorted(({"finding_id": _l_finding_id(key), "site_id": spec["site_id"], **L_BROWSER_DECISION}
                                 for key, spec in L_BROWSER_FINDINGS.items()), key=lambda d: d["finding_id"]))
        self.assertEqual(rows("SELECT (SELECT count(*) FROM suppression_reviews) AS reviews, "
                              "(SELECT count(*) FROM suppression_review_events) AS events"),
                         [{"reviews": 0, "events": 0}])
        self.assertEqual(rows("SELECT count(*) AS n FROM operator_sessions WHERE revoked_at IS NULL"), [{"n": 0}])

        # The manifest names exactly those records, database-dated future windows and the authoritative baseline.
        manifest = json.loads(manifest_bytes)
        with pg.database_engine.connect() as connection:
            baseline = l_browser_baseline(connection)
            today = connection.execute(text("SELECT clock_timestamp()")).scalar_one().astimezone(timezone.utc).date()
        window = manifest["window"]
        self.assertEqual(manifest, {
            "contract": L_BROWSER_SEED_CONTRACT, "synthetic": True, "api_base": pg.server.base,
            "frontend_origin": frontend,
            "sites": {"primary": L_BROWSER_SITE, "foreign": L_BROWSER_FOREIGN_SITE},
            "site_names": L_BROWSER_SITES,
            "operators": {"administrator": {"username": "admin", "operator_id": pg.admin_id, "administrator": True},
                          **{key: {"username": username, "display_name": display, "operator_id": ids[key],
                                   "site_id": site, "role": role}
                             for key, (username, display, site, role) in L_BROWSER_OPERATORS.items()}},
            "findings": {**{key: {"finding_id": _l_finding_id(key), "site_id": spec["site_id"],
                                  "asset_id": spec["asset_id"], "title": spec["title"], "severity": spec["severity"],
                                  "status": "active",
                                  "evidence": [{"evidence_ref": ref, "evidence_type": kind, "source": source}
                                               for ref, kind, source, _ in spec["evidence"]],
                                  "decision": L_BROWSER_DECISION}
                            for key, spec in L_BROWSER_FINDINGS.items()},
                         "unknown": {"finding_id": L_BROWSER_UNKNOWN_FINDING}},
            "window": window, "reviews": 0, "baseline": baseline,
        })
        review_by, expires_at = date.fromisoformat(window["review_by"]), date.fromisoformat(window["expires_at"])
        self.assertTrue(today + timedelta(days=29) <= review_by <= today + timedelta(days=30), window)
        self.assertTrue(today + timedelta(days=89) <= expires_at <= today + timedelta(days=90), window)
        self.assertEqual({table: entry["rows"] for table, entry in baseline.items()
                          if table in ("findings", "finding_evidence", "finding_decisions", "control_tower_assets",
                                       "finding_work_items", "finding_verification_history")},
                         {"findings": 2, "finding_evidence": 3, "finding_decisions": 2, "control_tower_assets": 0,
                          "finding_work_items": 0, "finding_verification_history": 0})
        self.assertTrue(all(re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]) for entry in baseline.values()))

        # Role matrix: each account signs in with its generated password only, under the product role mapping.
        clients: dict[str, Any] = {}
        for key, entry in credentials.items():
            with self.subTest(role=key):
                self.assertEqual(operators.Browser(pg.server, origin=frontend).login(
                    entry["username"], "not the seeded password").status, 401)
                client = operators.Browser(pg.server, origin=frontend)
                signed_in = client.login(entry["username"], entry["password"])
                self.assertEqual(signed_in.status, 200)
                session = signed_in.body
                self.assertEqual(session["account"]["operator_id"], ids[key])
                self.assertFalse(session["account"]["must_change_password"])
                if key == "administrator":
                    self.assertIs(session["administrator"], True)
                    self.assertIn("findings.suppress", session["global_permissions"])
                else:
                    _, _, site, role = L_BROWSER_OPERATORS[key]
                    self.assertIs(session["administrator"], False)
                    self.assertEqual([(s["site_id"], s["role"], s["permissions"]) for s in session["sites"]],
                                     [(site, role, list(oa.site_permissions(role)))] if site else [])
                clients[key] = client
        matrix = {key: [(s["site_id"], "findings.read" in s["permissions"], "findings.suppress" in s["permissions"])
                        for s in clients[key].call("GET", "/auth/session").body["sites"]]
                  for key in L_BROWSER_OPERATORS}
        self.assertEqual(matrix, {"reviewer": [(L_BROWSER_SITE, True, True)],
                                  "second_reviewer": [(L_BROWSER_SITE, True, True)],
                                  "viewer": [(L_BROWSER_SITE, True, False)],
                                  "responder": [(L_BROWSER_SITE, True, False)],
                                  "foreign": [(L_BROWSER_FOREIGN_SITE, True, True)], "unentitled": []})

        # The answers the browser check relies on, through the mounted product routes; refusals change nothing.
        reviewer, second_reviewer, viewer, responder, foreign, unentitled, admin = (
            clients[key] for key in ("reviewer", "second_reviewer", "viewer", "responder", "foreign", "unentitled",
                                     "administrator"))
        primary = manifest["findings"]["primary"]["finding_id"]
        foreign_finding = manifest["findings"]["foreign"]["finding_id"]
        unknown = manifest["findings"]["unknown"]["finding_id"]
        unknown_review = "srv_" + "0" * 32
        keys = iter(f"l-browser-seed-key-{n:06d}" for n in range(1, 1000))

        def at(site: str, suffix: str = "") -> str:
            return BASE.format(site=site) + suffix

        def act(client: Any, review: str, action: str, revision: int, *, site: str = L_BROWSER_SITE,
                **options: Any) -> Any:
            return client.call("POST", at(site, f"/{review}/{action}"), {"expected_revision": revision},
                               headers={"Idempotency-Key": next(keys)}, **options)

        def writes() -> list[Any]:
            return rows("SELECT (SELECT count(*) FROM suppression_reviews) AS reviews, "
                        "(SELECT count(*) FROM suppression_review_events) AS events")

        preview = reviewer.call("GET", at(L_BROWSER_SITE, f"/preview?finding_id={primary}"))
        self.assertEqual(preview.status, 200, preview.body)
        self.assertIn("no-store", preview.header("Cache-Control") or "")
        self.assertEqual(([e["evidence_ref"] for e in preview.body["evidence"]], preview.body["subject_revision"],
                          preview.body["proposal_allowed"], preview.body["live"]), (["l-ev-1", "l-ev-2"], 0, True, None))
        for label, client in (("viewer", viewer), ("responder", responder)):
            self.refused(client.call("GET", at(L_BROWSER_SITE, f"/preview?finding_id={primary}")), 403,
                         "permission_denied", f"{label} preview")
        for label, client, site, finding in (
                ("foreign reviewer on the primary site", foreign, L_BROWSER_SITE, primary),
                ("foreign reviewer through its own site", foreign, L_BROWSER_FOREIGN_SITE, primary),
                ("unentitled", unentitled, L_BROWSER_SITE, primary),
                ("unknown finding", reviewer, L_BROWSER_SITE, unknown),
                ("foreign finding through the primary site", reviewer, L_BROWSER_SITE, foreign_finding),
                ("unknown site", reviewer, "l-browser-z", primary),
                ("administrator on an unknown site", admin, "l-browser-z", primary)):
            self.refused(client.call("GET", at(site, f"/finding?finding_id={finding}")), 404, None, label)
        self.refused(reviewer.call("GET", at(L_BROWSER_SITE, f"/{unknown_review}")), 404, None, "unknown review")
        self.assertEqual(foreign.call("GET", at(L_BROWSER_FOREIGN_SITE, f"/finding?finding_id={foreign_finding}"))
                         .body["suppression"]["state"], "none")

        proposal = {"finding_id": primary, "expected_subject_digest": preview.body["subject_digest"],
                    "expected_revision": 0, "rationale": L_BROWSER_RATIONALE, "owner_id": ids["reviewer"],
                    "review_by": f"{window['review_by']}T23:59:59Z", "expires_at": f"{window['expires_at']}T23:59:59Z",
                    "citations": [{"evidence_ref": "l-ev-1", "evidence_type": "observation", "source": "collector"}]}
        quiet = writes()
        for label, client, status, code in (("viewer", viewer, 403, "permission_denied"),
                                            ("responder", responder, 403, "permission_denied"),
                                            ("foreign", foreign, 404, None), ("unentitled", unentitled, 404, None)):
            self.refused(client.call("POST", at(L_BROWSER_SITE), proposal, headers={"Idempotency-Key": next(keys)}),
                         status, code, f"{label} proposal")
        self.refused(reviewer.call("POST", at(L_BROWSER_SITE), proposal, csrf=False,
                                   headers={"Idempotency-Key": next(keys)}), 403, "csrf_failed", "proposal without CSRF")
        self.assertEqual(writes(), quiet)

        proposed = reviewer.call("POST", at(L_BROWSER_SITE), proposal, headers={"Idempotency-Key": next(keys)})
        self.assertEqual(proposed.status, 200, proposed.body)
        self.assertIn("no-store", proposed.header("Cache-Control") or "")
        record = proposed.body["review"]
        review = record["review_id"]
        self.assertRegex(review, r"^srv_[0-9a-f]{32}$")
        self.assertEqual((record["status"], record["revision"], record["issuer"]["operator_id"],
                          record["owner"]["operator_id"], [c["evidence_ref"] for c in record["citations"]],
                          record["citations"][0]["present"]),
                         ("proposed", 1, ids["reviewer"], ids["reviewer"], ["l-ev-1"], True))

        quiet = writes()
        self.refused(act(reviewer, review, "approve", 1), 403, "self_approval", "self-approval")
        self.refused(act(second_reviewer, review, "approve", 2), 409, "revision_conflict", "stale revision")
        self.refused(act(second_reviewer, review, "approve", 1, csrf=False), 403, "csrf_failed", "approval without CSRF")
        self.refused(act(viewer, review, "approve", 1), 403, "permission_denied", "viewer approval")
        self.refused(act(responder, review, "approve", 1), 403, "permission_denied", "responder approval")
        self.refused(act(foreign, review, "approve", 1), 404, None, "foreign approval")
        self.refused(act(foreign, review, "approve", 1, site=L_BROWSER_FOREIGN_SITE), 404, None,
                     "foreign approval through its own site")
        self.refused(act(second_reviewer, unknown_review, "approve", 1), 404, None, "unknown review approval")
        self.assertEqual(writes(), quiet)

        approved = act(second_reviewer, review, "approve", 1)
        self.assertEqual(approved.status, 200, approved.body)
        self.assertEqual((approved.body["review"]["status"], approved.body["review"]["revision"],
                          approved.body["review"]["approver"]["operator_id"]),
                         ("effective", 2, ids["second_reviewer"]))

        view = viewer.call("GET", at(L_BROWSER_SITE, f"/finding?finding_id={primary}"))
        self.assertEqual(view.status, 200)
        self.assertIn("no-store", view.header("Cache-Control") or "")
        self.assertEqual((view.body["suppression"]["state"], view.body["suppression"]["applicable"]["review_id"],
                          view.body["finding"]["status"], view.body["decision"]["action_band"],
                          view.body["decision"]["prioritization_excluded"], view.body["verification"]),
                         ("reviewed_false_positive", review, "active", "plan", False,
                          {"state": "unknown", "last_recorded": None}))
        history = viewer.call("GET", at(L_BROWSER_SITE, f"/{review}/history"))
        self.assertEqual(history.status, 200)
        self.assertIn("no-store", history.header("Cache-Control") or "")
        self.assertEqual([(e["action"], e["revision"], e["actor"]["operator_id"], e["actor_role"])
                          for e in history.body["items"]],
                         [("approved", 2, ids["second_reviewer"], "reviewer"),
                          ("proposed", 1, ids["reviewer"], "reviewer")])
        self.assertEqual(viewer.call("GET", at(L_BROWSER_SITE)).body["total"], 1)
        for label, client, site in (("foreign", foreign, L_BROWSER_SITE),
                                    ("foreign through its own site", foreign, L_BROWSER_FOREIGN_SITE),
                                    ("unentitled", unentitled, L_BROWSER_SITE)):
            self.refused(client.call("GET", at(site, f"/{review}")), 404, None, f"{label} detail")
            self.refused(client.call("GET", at(site, f"/{review}/history")), 404, None, f"{label} history")
        quiet = writes()
        self.refused(viewer.call("POST", at(L_BROWSER_SITE, f"/{review}/revoke"),
                                 {"expected_revision": 2, "reason": "viewer attempt"},
                                 headers={"Idempotency-Key": next(keys)}), 403, "permission_denied", "viewer revoke")
        self.assertEqual(writes(), quiet)
        self.assertEqual(admin.call("GET", at(L_BROWSER_SITE, f"/{review}")).body["status"], "effective")

        # The seeded findings satisfy the finding contract, so the product findings list answers for them.
        listed = viewer.call("GET", "/findings")
        self.assertEqual(listed.status, 200, listed.body)
        self.assertIn(primary, {item["finding_id"] for item in listed.body["items"]})
        self.assertTrue(all(len(item["dedupe_key"]) == 68 for item in listed.body["items"]))

        # A suppression review never changes findings, evidence, decisions, assets, remediation or verification.
        with pg.database_engine.connect() as connection:
            self.assertEqual(l_browser_baseline(connection), manifest["baseline"])
        for client in clients.values():
            self.assertEqual(client.call("POST", "/auth/logout").status, 204)
        self.assertEqual(rows("SELECT count(*) AS n FROM operator_sessions WHERE revoked_at IS NULL"), [{"n": 0}])


class LBrowserSeedKeyTests(unittest.TestCase):
    """Ungated: the browser seed writes finding keys in the shape the finding contract and the product require."""

    def test_seeded_dedupe_keys_meet_the_finding_contract_and_map_to_the_seeded_finding_ids(self) -> None:
        from app.finding_contracts import FindingResponse
        from app.finding_store import finding_id_for_dedupe

        field = FindingResponse.model_fields["dedupe_key"]
        bounds = {type(item).__name__: item for item in field.metadata}
        keys = {label: _l_dedupe_key(label) for label in L_BROWSER_FINDINGS}
        self.assertEqual(len(set(keys.values())), len(keys))
        for label, key in keys.items():
            with self.subTest(label=label):
                self.assertRegex(key, r"^fdk_[0-9a-f]{64}$")
                self.assertEqual(len(key), bounds["MinLen"].min_length)
                self.assertEqual(len(key), bounds["MaxLen"].max_length)
                self.assertEqual(finding_id_for_dedupe(key), _l_finding_id(label))


if __name__ == "__main__":
    unittest.main()
