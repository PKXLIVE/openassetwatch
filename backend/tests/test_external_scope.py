"""Verified external scope registry (CTEM-GAP-03, ADR-0002 AD-02): values and the guard.

The registry only records which external scope an operator has verified for
a site, and the guard answers whether a future provider operation may run.
Nothing here performs an external call.
"""

from __future__ import annotations

import ast
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.external_scope import (
    CAPABILITIES,
    MAX_VALIDITY,
    VERIFICATION_METHODS,
    ScopeValueError,
    effective_status,
    evaluate_guard,
    normalize_capabilities,
    normalize_evidence_covers,
    normalize_providers,
    normalize_scope,
    record_agrees,
    validate_expiry,
    validate_provider,
)

UTC = timezone.utc
T = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


def verified_row(**overrides) -> dict:
    row = {
        "scope_id": "scp_" + "a" * 32,
        "site_id": "site-a",
        "scope_type": "fqdn",
        "scope_value": "portal.example.com",
        "status": "verified",
        "allowed_capabilities": ["certificate-transparency-lookup", "passive-dns-lookup"],
        "blocked_providers": ["provider-x"],
        "retention_days": 90,
        "raw_payload_retention": "discard",
        "requester_label": "alex",
        "approver_label": "sam",
        "verification_method": "owner-attestation",
        "evidence_reference": "DOC-2026-001",
        "evidence_covers": ["portal.example.com"],
        "approved_at": T,
        "expires_at": T + timedelta(days=30),
        "revision": 2,
        "reason": "ownership attested",
        "principal": "api-admin-token",
        "actor_verification": "unverified",
        "created_at": T - timedelta(hours=1),
        "updated_at": T,
    }
    row.update(overrides)
    return row


def event_for(row: dict) -> dict:
    """The event that wrote `row`, field for field."""

    fields = (
        "scope_id", "site_id", "revision", "status", "scope_type", "scope_value", "allowed_capabilities",
        "blocked_providers", "retention_days", "raw_payload_retention", "verification_method",
        "evidence_reference", "evidence_covers", "approved_at", "expires_at", "reason", "principal",
        "actor_verification", "requester_label", "approver_label",
    )
    event = {field: row[field] for field in fields}
    event["actor_label"] = row["approver_label"] if row["status"] == "verified" else row["requester_label"]
    event["occurred_at"] = row["updated_at"]
    return event


def guard(row, *, capability="certificate-transparency-lookup", provider="provider-y", at=T + timedelta(days=1),
          event="auto"):
    latest = event_for(row) if event == "auto" and row is not None else (None if event == "auto" else event)
    return evaluate_guard(row, latest, capability=capability, provider=provider, at=at)


class ScopeValueTests(unittest.TestCase):
    def test_domains_are_canonical_lowercase_without_trailing_dot(self) -> None:
        self.assertEqual(normalize_scope("fqdn", "Portal.Example.COM."), "portal.example.com")
        self.assertEqual(normalize_scope("root-domain", "EXAMPLE.org"), "example.org")
        # Internationalized names are stored in their ASCII form.
        self.assertEqual(normalize_scope("fqdn", "bücher.example"), "xn--bcher-kva.example")

    def test_internationalized_names_keep_distinct_identities(self) -> None:
        # Older mappings fold these into other names (sharp s to "ss", final
        # sigma to sigma). Each is a distinct registrable name and stays one.
        pairs = (("faß.example", "fass.example"), ("ς.example", "σ.example"), ("straße.example", "strasse.example"))
        for left, right in pairs:
            with self.subTest(left=left):
                self.assertNotEqual(normalize_scope("fqdn", left), normalize_scope("fqdn", right))
        self.assertEqual(normalize_scope("fqdn", "faß.example"), "xn--fa-hia.example")
        self.assertEqual(normalize_scope("fqdn", "fass.example"), "fass.example")
        # ASCII letters are case-folded; an A-label is accepted as written.
        self.assertEqual(normalize_scope("fqdn", "Bücher.EXAMPLE"), "xn--bcher-kva.example")
        self.assertEqual(normalize_scope("fqdn", "XN--BCHER-KVA.example"), "xn--bcher-kva.example")
        # Characters that a lenient mapping would turn into other names are refused.
        for value in ("ｅｘａｍｐｌｅ.com", "BÜCHER.example", "xn--a.example", "ex\u200dample.com"):
            with self.subTest(value=value), self.assertRaises(ScopeValueError):
                normalize_scope("fqdn", value)

    def test_joiners_follow_idna2008_contextual_rules(self) -> None:
        # A zero width joiner or non-joiner is valid only in an IDNA2008
        # CONTEXTJ context, here directly after a virama (Devanagari KA and
        # VIRAMA, then SSA). There it is kept, so the three names stay distinct.
        virama = "\u0915\u094d"
        joined = normalize_scope("fqdn", virama + "\u200d\u0937.example")
        non_joined = normalize_scope("fqdn", virama + "\u200c\u0937.example")
        plain = normalize_scope("fqdn", virama + "\u0937.example")
        for value in (joined, non_joined, plain):
            self.assertRegex(value, r"^xn--[a-z0-9-]+\.example$")
        self.assertEqual(len({joined, non_joined, plain}), 3)
        # Outside that context a joiner is refused, never silently removed.
        for value in ("ex\u200dample.com", "ex\u200cample.com", "\u200dexample.com", "\u0915\u200d\u0937.example"):
            with self.subTest(value=ascii(value)), self.assertRaises(ScopeValueError):
                normalize_scope("fqdn", value)

    def test_invalid_domains_are_rejected(self) -> None:
        for value in ("*.example.com", "example", "-bad.example.com", "bad-.example.com", "a..example.com",
                      "exa mple.com", "1.2.3.4", "example.123", "a" * 64 + ".com", "", "http://example.com"):
            with self.subTest(value=value), self.assertRaises(ScopeValueError):
                normalize_scope("fqdn", value)

    def test_public_ip_must_be_global_and_canonical(self) -> None:
        self.assertEqual(normalize_scope("public-ip", "1.2.3.4"), "1.2.3.4")
        self.assertEqual(normalize_scope("public-ip", "2001:4860:0:0::0068"), "2001:4860::68")
        for value in ("10.0.0.1", "192.168.1.1", "127.0.0.1", "169.254.1.1", "192.0.2.1", "100.64.0.1",
                      "::1", "fe80::1", "fd00::1", "::ffff:1.2.3.4", "224.0.0.1", "1.2.3.0/24", "not-an-ip"):
            with self.subTest(value=value), self.assertRaises(ScopeValueError):
                normalize_scope("public-ip", value)

    def test_cidr_must_be_exact_global_and_bounded(self) -> None:
        self.assertEqual(normalize_scope("cidr", "1.2.3.0/24"), "1.2.3.0/24")
        self.assertEqual(normalize_scope("cidr", "2001:4860:0::/48"), "2001:4860::/48")
        # Host bits set are rejected rather than silently widened or truncated.
        for value in ("1.2.3.4/24", "10.0.0.0/8", "0.0.0.0/0", "1.0.0.0/7", "2001::/15", "1.2.3.4", "1.2.3.0/33"):
            with self.subTest(value=value), self.assertRaises(ScopeValueError):
                normalize_scope("cidr", value)

    def test_cidr_containing_any_nonpublic_space_is_rejected(self) -> None:
        # Each of these is classified as global at the network level, yet
        # contains private, shared, documentation, or other special space.
        for value in ("192.0.0.0/8", "172.0.0.0/8", "100.0.0.0/8", "198.0.0.0/8", "203.0.0.0/8",
                      "2001::/16", "2001:db8::/31", "2002::/16", "3ffe::/16"):
            with self.subTest(value=value), self.assertRaises(ScopeValueError):
                normalize_scope("cidr", value)
        for value in ("8.0.0.0/8", "1.2.3.0/24", "100.128.0.0/9", "172.32.0.0/11", "2a00::/16", "2001:4860::/32"):
            with self.subTest(value=value):
                self.assertEqual(normalize_scope("cidr", value), value)

    def test_asn_is_canonical_and_public(self) -> None:
        self.assertEqual(normalize_scope("asn", "as13335"), "AS13335")
        self.assertEqual(normalize_scope("asn", "15169"), "AS15169")
        for value in ("AS0", "AS23456", "AS64496", "AS64512", "AS65535", "AS4200000000", "AS4294967296", "ASX",
                      "AS-1"):
            with self.subTest(value=value), self.assertRaises(ScopeValueError):
                normalize_scope("asn", value)

    def test_unknown_scope_type_is_rejected(self) -> None:
        with self.assertRaises(ScopeValueError):
            normalize_scope("url", "https://example.com")

    def test_capabilities_and_providers_are_validated_and_canonical(self) -> None:
        self.assertEqual(
            normalize_capabilities(["passive-dns-lookup", "certificate-transparency-lookup", "passive-dns-lookup"]),
            ["certificate-transparency-lookup", "passive-dns-lookup"],
        )
        for value in ([], ["active-scan"], ["credential-check"]):
            with self.subTest(value=value), self.assertRaises(ScopeValueError):
                normalize_capabilities(value)
        # The capability vocabulary has no active, credential, or arbitrary-request operations.
        self.assertFalse({"active-scan", "credential-check", "url-retrieval"} & set(CAPABILITIES))
        self.assertEqual(normalize_providers(["Provider-B", "provider-a", "provider-a"]), ["provider-a", "provider-b"])
        self.assertEqual(normalize_providers([]), [])
        for value in ("", "bad provider", "-x", "x" * 65):
            with self.subTest(value=value), self.assertRaises(ScopeValueError):
                validate_provider(value)

    def test_evidence_must_cover_the_exact_scope(self) -> None:
        self.assertEqual(
            normalize_evidence_covers("fqdn", "portal.example.com", ["PORTAL.example.com.", "api.example.com"]),
            ["api.example.com", "portal.example.com"],
        )
        # Evidence for the root domain does not cover a hostname under it, and
        # evidence for a network does not cover an address inside it.
        for scope_type, scope, covers in (
            ("fqdn", "portal.example.com", ["example.com"]),
            ("root-domain", "example.com", ["portal.example.com"]),
            ("public-ip", "1.2.3.4", ["1.2.3.5"]),
            ("cidr", "1.2.3.0/24", ["1.2.0.0/16"]),
            ("asn", "AS13335", ["AS15169"]),
            ("fqdn", "portal.example.com", []),
        ):
            with self.subTest(scope=scope, covers=covers), self.assertRaises(ScopeValueError):
                normalize_evidence_covers(scope_type, scope, covers)

    def test_expiry_must_follow_approval_within_the_maximum_validity(self) -> None:
        self.assertEqual(validate_expiry(T + MAX_VALIDITY, approved_at=T), T + MAX_VALIDITY)
        for value in (T, T - timedelta(seconds=1), T + MAX_VALIDITY + timedelta(seconds=1),
                      datetime(2026, 12, 31)):  # naive times are rejected
            with self.subTest(value=value), self.assertRaises(ScopeValueError):
                validate_expiry(value, approved_at=T)

    def test_verification_methods_are_attestation_or_administrator_record_review(self) -> None:
        self.assertEqual(
            set(VERIFICATION_METHODS),
            {"owner-attestation", "customer-attestation", "administrator-ownership-record-review",
             "administrator-authorization-record-review"},
        )


class GuardTests(unittest.TestCase):
    def test_verified_scope_allows_an_allowed_capability_and_unblocked_provider(self) -> None:
        decision = guard(verified_row())
        self.assertEqual((decision["allowed"], decision["reason_code"]), (True, "SCOPE_AUTHORIZED"))
        self.assertEqual((decision["scope_id"], decision["revision"]), ("scp_" + "a" * 32, 2))

    def test_denials(self) -> None:
        cases = (
            ("SCOPE_NOT_REGISTERED", None, {}),
            ("SCOPE_NOT_VERIFIED", verified_row(status="proposed", approved_at=None, expires_at=None,
                                                verification_method=None, evidence_reference=None,
                                                evidence_covers=None, approver_label=None), {}),
            ("SCOPE_REJECTED", verified_row(status="rejected"), {}),
            ("CAPABILITY_NOT_ALLOWED", verified_row(), {"capability": "registration-lookup"}),
            ("CAPABILITY_UNKNOWN", verified_row(), {"capability": "active-scan"}),
            ("PROVIDER_BLOCKED", verified_row(), {"provider": "provider-x"}),
            ("PROVIDER_INVALID", verified_row(), {"provider": "Bad Provider"}),
            ("SCOPE_NOT_YET_APPROVED", verified_row(), {"at": T - timedelta(seconds=1)}),
        )
        for code, row, kwargs in cases:
            with self.subTest(code=code):
                decision = guard(row, **kwargs)
                self.assertEqual((decision["allowed"], decision["reason_code"]), (False, code))

    def test_expiry_denies_at_the_exact_cutoff(self) -> None:
        row = verified_row()
        expires = row["expires_at"]
        self.assertTrue(guard(row, at=expires - timedelta(microseconds=1))["allowed"])
        at_cutoff = guard(row, at=expires)
        self.assertEqual((at_cutoff["allowed"], at_cutoff["reason_code"]), (False, "SCOPE_EXPIRED"))
        self.assertEqual(effective_status(row, expires), "expired")
        self.assertEqual(effective_status(row, expires - timedelta(microseconds=1)), "verified")

    def test_record_that_disagrees_with_its_history_is_denied(self) -> None:
        row = verified_row()
        tampered = dict(event_for(row), expires_at=row["expires_at"] - timedelta(days=1))
        self.assertFalse(record_agrees(row, tampered))
        self.assertFalse(record_agrees(row, None))
        self.assertTrue(record_agrees(row, event_for(row)))
        for latest in (tampered, None):
            with self.subTest(latest=latest is None):
                decision = guard(row, event=latest)
                self.assertEqual((decision["allowed"], decision["reason_code"]), (False, "SCOPE_RECORD_INCONSISTENT"))

    def test_requester_or_approver_drift_after_approval_is_inconsistent(self) -> None:
        row = verified_row()
        event = event_for(row)
        for field, value in (("requester_label", "mallory"), ("approver_label", "mallory")):
            with self.subTest(field=field):
                drifted = dict(row, **{field: value})
                self.assertFalse(record_agrees(drifted, event))
                decision = guard(drifted, event=event)
                self.assertEqual((decision["allowed"], decision["reason_code"]), (False, "SCOPE_RECORD_INCONSISTENT"))
        # The actor of a verification is its approver; of a proposal, its requester.
        self.assertFalse(record_agrees(row, dict(event, actor_label="alex")))
        proposed = verified_row(status="proposed", approver_label=None, verification_method=None,
                                evidence_reference=None, evidence_covers=None, approved_at=None, expires_at=None)
        self.assertTrue(record_agrees(proposed, event_for(proposed)))
        self.assertFalse(record_agrees(proposed, dict(event_for(proposed), actor_label="sam")))

    def test_guard_requires_an_aware_evaluation_time(self) -> None:
        with self.assertRaises(ScopeValueError):
            guard(verified_row(), at=datetime(2026, 12, 2))



class BoundaryTests(unittest.TestCase):
    APP_ROOT = Path(__file__).resolve().parents[1] / "app"

    def test_registry_makes_no_network_calls(self) -> None:
        for module in ("external_scope.py", "external_scope_store.py", "external_scope_contracts.py"):
            tree = ast.parse((self.APP_ROOT / module).read_text(encoding="utf-8"))
            imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                        for alias in node.names}
            imported |= {(node.module or "").lstrip(".").split(".")[0] for node in ast.walk(tree)
                         if isinstance(node, ast.ImportFrom)}
            with self.subTest(module=module):
                self.assertFalse(imported & {"httpx", "requests", "urllib", "socket", "http", "aiohttp",
                                             "advisory_transport", "local_ai_transport"}, imported)

    def test_decisions_findings_scoring_and_ai_do_not_read_the_registry(self) -> None:
        for module in ("decisions.py", "decision_store.py", "findings.py", "finding_service.py", "risk.py",
                       "ai_advisor.py", "local_ai.py", "outcome_metrics.py", "outcome_metrics_store.py"):
            with self.subTest(module=module):
                self.assertNotIn("external_scope", (self.APP_ROOT / module).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
