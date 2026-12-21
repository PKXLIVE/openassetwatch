"""Unit tests for operator access rules that need no database.

Password policy and hashing, session and CSRF tokens, the login challenge,
trusted origins, role permissions and the password-hashing gate are checked
here. Routes and persistence are covered by ``test_operator_access_postgres``.
"""

from __future__ import annotations

import os
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from app import operator_access as oa

T = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)


class PasswordPolicyTests(unittest.TestCase):
    def test_length_is_between_12_and_256_characters(self) -> None:
        for refused in ("", "x" * 11, "x" * 257):
            with self.assertRaises(oa.PasswordPolicyError):
                oa.check_password_policy(refused)
        for accepted in ("x" * 12, "x" * 256):
            self.assertEqual(oa.check_password_policy(accepted), accepted)

    def test_there_are_no_composition_rules(self) -> None:
        for value in ("aaaaaaaaaaaa", "correct horse battery", "123456789012", "ÄÖÜäöüßéèêëî"):
            self.assertEqual(oa.check_password_policy(value), value)

    def test_length_counts_characters_after_canonical_composition(self) -> None:
        # Twelve decomposed "é" are 24 code points but twelve characters.
        decomposed = "é" * 12
        self.assertEqual(oa.check_password_policy(decomposed), "é" * 12)
        with self.assertRaises(oa.PasswordPolicyError):
            oa.check_password_policy("é" * 11)

    def test_a_non_string_is_refused(self) -> None:
        for value in (None, 123456789012, b"x" * 12):
            with self.assertRaises(oa.PasswordPolicyError):
                oa.check_password_policy(value)  # type: ignore[arg-type]


class PasswordHashTests(unittest.TestCase):
    def test_a_hash_verifies_only_its_own_password(self) -> None:
        encoded = oa.hash_password("correct horse battery")
        self.assertTrue(oa.verify_password("correct horse battery", encoded))
        self.assertFalse(oa.verify_password("correct horse batterY", encoded))
        self.assertNotIn("correct horse battery", encoded)

    def test_equivalent_compositions_verify_alike(self) -> None:
        encoded = oa.hash_password("é" * 12)
        self.assertTrue(oa.verify_password("é" * 12, encoded))

    def test_each_hash_has_its_own_salt(self) -> None:
        self.assertNotEqual(oa.hash_password("x" * 12), oa.hash_password("x" * 12))

    def test_the_hash_names_its_fixed_parameters(self) -> None:
        encoded = oa.hash_password("x" * 12)
        self.assertTrue(encoded.startswith("scrypt$v1$n=32768,r=8,p=3$"), encoded)
        self.assertLessEqual(len(encoded), 255)
        self.assertFalse(oa.needs_rehash(encoded))

    @staticmethod
    def _legacy_hash(password: str) -> str:
        """A hash at the cost checkpoint 1 first shipped: N=2^15, r=8, p=1."""

        salt = b"\x01" * 16
        digest = oa.hashlib.scrypt(password.encode("utf-8"), salt=salt, n=1 << 15, r=8, p=1,
                                   maxmem=64 << 20, dklen=32)
        return "$".join(("scrypt", "v1", "n=32768,r=8,p=1", oa._b64(salt), oa._b64(digest)))

    def test_a_hash_at_the_earlier_cost_still_verifies_and_needs_rehashing(self) -> None:
        legacy = self._legacy_hash("x" * 12)
        self.assertTrue(oa.verify_password("x" * 12, legacy))
        self.assertFalse(oa.verify_password("y" * 12, legacy))
        self.assertTrue(oa.needs_rehash(legacy))

    def test_only_the_current_and_earlier_costs_are_computed(self) -> None:
        legacy = self._legacy_hash("x" * 12)
        _, _, _, salt, digest = legacy.split("$")
        for params in ("n=32768,r=8,p=2", "n=65536,r=8,p=3", "n=32768,r=16,p=3", "n=32768,r=8,p=30"):
            with self.subTest(params=params):
                encoded = "$".join(("scrypt", "v1", params, salt, digest))
                with patch.object(oa.hashlib, "scrypt", side_effect=AssertionError("computed")):
                    self.assertFalse(oa.verify_password("x" * 12, encoded))

    def test_damaged_or_foreign_hashes_never_verify(self) -> None:
        good = oa.hash_password("x" * 12)
        algorithm, version, params, salt, digest = good.split("$")
        damaged = [
            "",
            "plain",
            good + "$extra",
            "$".join(["bcrypt", version, params, salt, digest]),
            "$".join([algorithm, "v2", params, salt, digest]),
            # A stored cost other than the fixed one is never computed, so a
            # damaged row cannot make verification allocate unbounded memory.
            "$".join([algorithm, version, "n=1073741824,r=8,p=1", salt, digest]),
            "$".join([algorithm, version, "n=16384,r=8,p=1", salt, digest]),
            "$".join([algorithm, version, params, "!!", digest]),
            "$".join([algorithm, version, params, salt, digest[:-4]]),
        ]
        for encoded in damaged:
            with self.subTest(encoded=encoded[:40]):
                self.assertFalse(oa.verify_password("x" * 12, encoded))

    def test_an_oversized_candidate_is_refused_without_hashing(self) -> None:
        encoded = oa.hash_password("x" * 12)
        with patch.object(oa.hashlib, "scrypt", side_effect=AssertionError("hashed")):
            self.assertFalse(oa.verify_password("x" * (oa.MAX_PASSWORD_CHARACTERS + 1), encoded))

    def test_the_unknown_account_hash_verifies_nothing(self) -> None:
        self.assertFalse(oa.verify_password("x" * 12, oa.unknown_account_hash()))
        # Unknown usernames cost the same as current hashes.
        self.assertTrue(oa.unknown_account_hash().startswith("scrypt$v1$n=32768,r=8,p=3$"))


class UsernameTests(unittest.TestCase):
    def test_usernames_are_trimmed_and_lowercased(self) -> None:
        self.assertEqual(oa.normalize_username("  Alice.Ops-1 "), "alice.ops-1")

    def test_usernames_outside_the_allowed_form_are_refused(self) -> None:
        for value in ("", "ab", "a" * 65, "-alice", ".alice", "al ice", "alice@example", "álice", None, 5):
            with self.subTest(value=value):
                self.assertIsNone(oa.normalize_username(value))  # type: ignore[arg-type]
        self.assertEqual(oa.normalize_username("a" * 64), "a" * 64)


class TokenTests(unittest.TestCase):
    def test_identifiers_have_their_stated_forms(self) -> None:
        self.assertRegex(oa.new_operator_id(), r"^opr_[0-9a-f]{32}$")
        self.assertRegex(oa.new_session_id(), r"^ses_[0-9a-f]{32}$")
        self.assertRegex(oa.new_csrf_nonce(), r"^[0-9a-f]{64}$")

    def test_session_tokens_are_random_and_stored_only_as_digests(self) -> None:
        first, second = oa.new_session_token(), oa.new_session_token()
        self.assertNotEqual(first, second)
        self.assertGreaterEqual(len(first), 43)
        digest = oa.token_digest(first)
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertNotIn(first, digest)

    def test_the_csrf_token_depends_on_both_the_session_token_and_the_nonce(self) -> None:
        token, nonce = oa.new_session_token(), oa.new_csrf_nonce()
        value = oa.csrf_token(token, nonce)
        self.assertEqual(value, oa.csrf_token(token, nonce))
        self.assertNotEqual(value, oa.csrf_token(oa.new_session_token(), nonce))
        self.assertNotEqual(value, oa.csrf_token(token, oa.new_csrf_nonce()))
        self.assertTrue(oa.csrf_matches(token, nonce, value))
        for wrong in (None, "", value[:-1], value.upper(), oa.csrf_token(token, oa.new_csrf_nonce())):
            self.assertFalse(oa.csrf_matches(token, nonce, wrong))  # type: ignore[arg-type]


class SessionExpiryTests(unittest.TestCase):
    def test_a_session_is_current_only_strictly_before_both_expiries(self) -> None:
        idle, absolute = T + oa.IDLE_TIMEOUT, T + oa.ABSOLUTE_TIMEOUT
        self.assertTrue(oa.session_current(idle, absolute, T))
        self.assertTrue(oa.session_current(idle, absolute, idle - timedelta(microseconds=1)))
        for now in (idle, idle + timedelta(microseconds=1), absolute + timedelta(seconds=1)):
            with self.subTest(now=now):
                self.assertFalse(oa.session_current(idle, absolute, now))

    def test_the_absolute_expiry_ends_a_session_whose_idle_expiry_is_later(self) -> None:
        absolute = T + timedelta(minutes=5)
        idle = T + oa.IDLE_TIMEOUT
        self.assertTrue(oa.session_current(idle, absolute, absolute - timedelta(microseconds=1)))
        self.assertFalse(oa.session_current(idle, absolute, absolute))


class LoginChallengeTests(unittest.TestCase):
    def test_a_fresh_challenge_verifies_until_it_expires(self) -> None:
        cookie, login_token, expires_at = oa.issue_login_challenge(T)
        self.assertEqual(expires_at, T + oa.LOGIN_CHALLENGE_LIFETIME)
        self.assertTrue(oa.login_challenge_matches(cookie, login_token, T))
        self.assertTrue(oa.login_challenge_matches(cookie, login_token, expires_at - timedelta(seconds=1)))
        self.assertFalse(oa.login_challenge_matches(cookie, login_token, expires_at))

    def test_the_token_must_belong_to_the_cookie(self) -> None:
        cookie, login_token, _ = oa.issue_login_challenge(T)
        other_cookie, other_token, _ = oa.issue_login_challenge(T)
        self.assertFalse(oa.login_challenge_matches(cookie, other_token, T))
        self.assertFalse(oa.login_challenge_matches(other_cookie, login_token, T))

    def test_damaged_challenges_never_verify(self) -> None:
        cookie, login_token, _ = oa.issue_login_challenge(T)
        nonce, expiry = cookie.split(".")
        for bad_cookie, bad_token in [
            (None, login_token), (cookie, None), ("", login_token), (cookie, ""),
            ("nodot", login_token), (f"{nonce}.notanumber", login_token),
            # Extending the expiry changes what the token signs.
            (f"{nonce}.{int(expiry) + 3600}", login_token),
            (f"!!.{expiry}", login_token), (cookie + ".x", login_token),
        ]:
            with self.subTest(cookie=bad_cookie, token=bad_token):
                self.assertFalse(oa.login_challenge_matches(bad_cookie, bad_token, T))  # type: ignore[arg-type]


class TrustedOriginTests(unittest.TestCase):
    def test_no_configured_origin_trusts_nothing(self) -> None:
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop(oa.TRUSTED_ORIGINS_ENV, None)
            self.assertFalse(oa.origin_trusted("https://oaw.example"))

    def test_only_exact_configured_origins_are_trusted(self) -> None:
        with patch.dict(os.environ, {oa.TRUSTED_ORIGINS_ENV: "https://oaw.example, https://oaw.example:8443"}):
            self.assertTrue(oa.origin_trusted("https://oaw.example"))
            self.assertTrue(oa.origin_trusted("https://oaw.example:8443"))
            for origin in (None, "", "null", "https://oaw.example/", "http://oaw.example",
                           "https://OAW.example.evil", "https://evil.example"):
                with self.subTest(origin=origin):
                    self.assertFalse(oa.origin_trusted(origin))  # type: ignore[arg-type]

    def test_a_configured_wildcard_or_path_is_ignored(self) -> None:
        with patch.dict(os.environ, {oa.TRUSTED_ORIGINS_ENV: "*, null, https://oaw.example/app"}):
            for origin in ("*", "null", "https://oaw.example/app", "https://oaw.example"):
                self.assertFalse(oa.origin_trusted(origin))


class PermissionTests(unittest.TestCase):
    VIEWER = {"inventory.read", "findings.read", "decisions.read", "exposure.read", "scope.read",
              "importance.read", "work.read", "verification.read", "metrics.read"}
    RESPONDER = VIEWER | {"work.update", "findings.acknowledge", "advisor.query"}
    REVIEWER = RESPONDER | {"findings.suppress", "scope.manage", "exposure.manage", "importance.manage", "ownership.manage"}
    ADMIN = REVIEWER | {"operators.manage", "sites.manage", "identity.manage", "catalog.manage",
                        "policies.manage", "ingestion.manage", "audit.read"}

    def test_site_roles_carry_the_contract_permissions(self) -> None:
        self.assertEqual(set(oa.site_permissions("viewer")), self.VIEWER)
        self.assertEqual(set(oa.site_permissions("responder")), self.RESPONDER)
        self.assertEqual(set(oa.site_permissions("reviewer")), self.REVIEWER)
        with self.assertRaises(KeyError):
            oa.site_permissions("administrator")

    def test_only_administrators_have_global_permissions(self) -> None:
        self.assertEqual(oa.global_permissions(False), [])
        self.assertEqual(set(oa.global_permissions(True)), self.ADMIN)

    def test_permission_lists_are_sorted(self) -> None:
        self.assertEqual(oa.site_permissions("reviewer"), sorted(oa.site_permissions("reviewer")))
        self.assertEqual(oa.global_permissions(True), sorted(oa.global_permissions(True)))


class HashGateTests(unittest.TestCase):
    def test_the_gate_admits_at_most_its_capacity_without_waiting(self) -> None:
        gate = oa.HashGate(2)
        self.assertTrue(gate.try_enter())
        self.assertTrue(gate.try_enter())
        self.assertFalse(gate.try_enter())
        gate.leave()
        self.assertTrue(gate.try_enter())

    def test_the_gate_context_refuses_with_authentication_busy(self) -> None:
        gate = oa.HashGate(1)
        with gate.slot():
            with self.assertRaises(oa.OperatorAccessError) as caught:
                with gate.slot():
                    pass
            self.assertEqual((caught.exception.status, caught.exception.code), (429, "authentication_busy"))
            self.assertEqual(caught.exception.retry_after, 1)
        with gate.slot():
            pass

    def test_the_gate_is_safe_across_threads(self) -> None:
        gate = oa.HashGate(3)
        entered: list[bool] = []
        barrier = threading.Barrier(8)

        def attempt() -> None:
            barrier.wait()
            entered.append(gate.try_enter())

        threads = [threading.Thread(target=attempt) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(entered.count(True), 3)


class TextFieldTests(unittest.TestCase):
    def test_display_names_and_reasons_are_trimmed_bounded_and_printable(self) -> None:
        self.assertEqual(oa.clean_text(" Alice ", field="display_name", maximum=120), "Alice")
        for bad in ("", "   ", "a" * 121, "bad\nname", "bad\x00name", None):
            with self.subTest(value=bad):
                with self.assertRaises(oa.OperatorAccessError) as caught:
                    oa.clean_text(bad, field="display_name", maximum=120)  # type: ignore[arg-type]
                self.assertEqual(caught.exception.status, 400)


if __name__ == "__main__":
    unittest.main()
