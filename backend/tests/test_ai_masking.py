"""Deterministic masking of AI Advisor model input (EXPERIMENTAL preview engine).

These tests exercise the pure engine only: policy parsing, which values are
masked, consistent and deterministic placeholders, secrets that are never
kept, facts that stay readable, and the fail-closed verification pass.
Nothing here reaches a database, a model provider or the network.
"""

from __future__ import annotations

import copy
import json
import unittest
from unittest.mock import patch

from app import ai_masking
from app.ai_masking import (
    LOCKED_CLASSES,
    MASKING_CLASSES,
    MAX_OPERATOR_TERMS,
    POLICY_VERSION,
    MaskingRefused,
    Placeholder,
    mask_model_input,
    parse_masking_policy,
    serialize_model_context,
)

SECRET_TOKEN = "Zq8vR3nT6yW1pL4sK7dF0gH2jM5bX9cV"
PRIVATE_KEY = (
    "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEAsynthetic\n"
    "-----END PRIVATE KEY-----"
)
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.c3ludGhldGljc2lnbmF0dXJl"


def policy(**classes: bool) -> object:
    return parse_masking_policy({"version": POLICY_VERSION, "classes": classes})


def context() -> dict:
    """A provider-bound Advisor context in the shape ``build_tool_context`` produces."""

    return {
        "scope": {"site_id": "acme-paris", "asset_id": "payroll-db01", "finding_id": None},
        "data_state": "live",
        "evidence": [
            {
                "evidence_id": "asset:acme-paris:payroll-db01:observation:86e7968f717e7909",
                "asset_id": "payroll-db01",
                "site_id": "acme-paris",
                "summary": "payroll-db01: dns address-record payroll-db01.corp.acme.test=10.20.30.40",
                "source": "deterministic-findings-risk-engine",
            },
            {
                "evidence_id": "finding:fnd_" + "a" * 32,
                "finding_id": "fnd_" + "a" * 32,
                "summary": "CVE-2024-3094 (CWE-506) matched on payroll-db01; upgrade to 5.6.1.",
            },
        ],
        "tool_results": {
            "asset_evidence": {
                "items": [
                    {
                        "asset_id": "payroll-db01",
                        "hostname": "payroll-db01",
                        "primary_ip": "10.20.30.40",
                        "mac": "00:1A:2B:3C:4D:5E",
                        "owner": "jdoe",
                        "category": "server",
                        "risk_score": 70,
                        "observation_evidence": [
                            {"kind": "address-record", "protocol": "dns",
                             "value": "payroll-db01.corp.acme.test=10.20.30.40"},
                            {"kind": "dhcp-lease", "protocol": "dhcp", "value": "client 001a.2b3c.4d5e from 1.2.3.4"},
                        ],
                    }
                ]
            },
            "component_inventory": {
                "items": [
                    {"component_name": "xz-utils", "version": "5.6.0.1", "fixed_version": "5.6.1.2",
                     "advisory_id": "adv_" + "b" * 32}
                ]
            },
            "site_summary": {"items": [{"site_id": "acme-paris", "name": "Acme Paris HQ", "contact": "it@acme.test"}]},
        },
    }


def masked_text(result: ai_masking.MaskedInput) -> str:
    return result.question + "\n" + serialize_model_context(result.context)


class PolicyTests(unittest.TestCase):
    def test_no_policy_masks_every_class_and_locks_secrets(self) -> None:
        parsed = parse_masking_policy(None)
        self.assertEqual(parsed.version, POLICY_VERSION)
        self.assertTrue(all(parsed.masked(name) for name in MASKING_CLASSES))
        self.assertEqual(parsed.operator_terms, ())
        self.assertEqual(LOCKED_CLASSES, frozenset({"secrets"}))

    def test_an_omitted_class_is_masked(self) -> None:
        parsed = parse_masking_policy({"version": POLICY_VERSION, "classes": {"hostnames": False}})
        self.assertFalse(parsed.masked("hostnames"))
        for name in MASKING_CLASSES:
            if name != "hostnames":
                self.assertTrue(parsed.masked(name), name)

    def test_unknown_policies_are_refused(self) -> None:
        for value in (
            {},
            {"classes": {}},
            {"version": "oaw.ai-masking.policy.v2"},
            {"version": POLICY_VERSION.upper()},
            {"version": POLICY_VERSION, "classes": {"hostname": True}},
            {"version": POLICY_VERSION, "classes": {"HOSTNAMES": True}},
            {"version": POLICY_VERSION, "mask_everything": True},
            {"version": POLICY_VERSION, "tenant_id": "other"},
        ):
            with self.subTest(value=value), self.assertRaises(MaskingRefused) as refused:
                parse_masking_policy(value)
            self.assertEqual(refused.exception.code, "masking_policy_unknown")
            self.assertEqual(refused.exception.status, 400)

    def test_malformed_policies_are_refused(self) -> None:
        for value in (
            "all",
            [POLICY_VERSION],
            {"version": POLICY_VERSION, "classes": []},
            {"version": POLICY_VERSION, "classes": {"hostnames": 1}},
            {"version": POLICY_VERSION, "classes": {"hostnames": "false"}},
            {"version": POLICY_VERSION, "classes": {"hostnames": None}},
            {"version": POLICY_VERSION, "operator_terms": "acme"},
            {"version": POLICY_VERSION, "operator_terms": [7]},
            {"version": POLICY_VERSION, "operator_terms": ["ab"]},
            {"version": POLICY_VERSION, "operator_terms": ["x" * 129]},
            {"version": POLICY_VERSION, "operator_terms": ["acme\nlabs"]},
            {"version": POLICY_VERSION, "operator_terms": ["   "]},
            {"version": POLICY_VERSION, "operator_terms": [f"term-{index}" for index in range(MAX_OPERATOR_TERMS + 1)]},
        ):
            with self.subTest(value=value), self.assertRaises(MaskingRefused) as refused:
                parse_masking_policy(value)
            self.assertEqual(refused.exception.code, "masking_policy_invalid")
            self.assertEqual(refused.exception.status, 400)

    def test_secrets_cannot_be_unmasked(self) -> None:
        with self.assertRaises(MaskingRefused) as refused:
            parse_masking_policy({"version": POLICY_VERSION, "classes": {"secrets": False}})
        self.assertEqual(refused.exception.code, "masking_policy_locked")
        self.assertTrue(parse_masking_policy({"version": POLICY_VERSION, "classes": {"secrets": True}}).masked("secrets"))

    def test_operator_terms_are_bounded_trimmed_and_deduplicated(self) -> None:
        parsed = parse_masking_policy({"version": POLICY_VERSION, "operator_terms": [
            "  Project Falcon ", "project falcon", "x" * 128, "abc"]})
        self.assertEqual(parsed.operator_terms, ("Project Falcon", "x" * 128, "abc"))
        terms = [f"term-{index:03d}" for index in range(MAX_OPERATOR_TERMS)]
        self.assertEqual(len(parse_masking_policy({"version": POLICY_VERSION, "operator_terms": terms}).operator_terms),
                         MAX_OPERATOR_TERMS)

    def test_refusals_never_echo_policy_values(self) -> None:
        with self.assertRaises(MaskingRefused) as refused:
            parse_masking_policy({"version": POLICY_VERSION, "operator_terms": ["Secret Customer\x07"]})
        self.assertNotIn("Secret Customer", str(refused.exception))
        self.assertNotIn("Secret Customer", refused.exception.summary)


class MaskingTests(unittest.TestCase):
    def test_identifiers_are_replaced_by_typed_placeholders(self) -> None:
        result = mask_model_input(question="Why is payroll-db01 at risk?", context=context(),
                                  policy=parse_masking_policy(None), known=[("site_names", "Acme Paris HQ")])
        text = masked_text(result)
        for value in ("payroll-db01", "corp.acme.test", "10.20.30.40", "1.2.3.4", "00:1A:2B:3C:4D:5E",
                      "001a.2b3c.4d5e", "jdoe", "acme-paris", "Acme Paris HQ", "it@acme.test"):
            self.assertNotIn(value.casefold(), text.casefold(), value)
        classes = {item.masking_class for item in result.placeholders}
        self.assertTrue({"hostnames", "ip_addresses", "hardware_addresses", "usernames", "site_names",
                         "email_addresses"} <= classes, classes)
        self.assertIn("IP_PRIV_1", text)
        self.assertIn("IP_PUB_1", text)
        self.assertRegex(text, r"\bMAC_1\b")
        self.assertRegex(text, r"\bEMAIL_1\b")
        self.assertRegex(text, r"\bUSER_1\b")

    def test_the_same_value_gets_the_same_placeholder_everywhere(self) -> None:
        result = mask_model_input(question="Is PAYROLL-DB01 exposed?", context=context(),
                                  policy=parse_masking_policy(None))
        host = result.question.split()[1]
        self.assertRegex(host, r"^HOST_\d+$")
        site = result.context["scope"]["site_id"]
        self.assertRegex(site, r"^SITE_\d+$")
        self.assertEqual(result.context["scope"]["asset_id"], host)
        item = result.context["tool_results"]["asset_evidence"]["items"][0]
        self.assertEqual((item["asset_id"], item["hostname"]), (host, host))
        self.assertEqual(result.context["evidence"][0]["evidence_id"],
                         f"asset:{site}:{host}:observation:86e7968f717e7909")
        macs = {token for token in masked_text(result).split() if token.startswith("MAC_")}
        self.assertEqual(item["mac"], "MAC_1")
        self.assertIn("client MAC_1 from", item["observation_evidence"][1]["value"])
        self.assertEqual(macs, {"MAC_1"})

    def test_placeholders_are_deterministic_and_numbered_by_first_appearance(self) -> None:
        first = mask_model_input(question="Compare host-b.example.test with host-a.example.test", context={},
                                 policy=parse_masking_policy(None))
        second = mask_model_input(question="Compare host-b.example.test with host-a.example.test", context={},
                                  policy=parse_masking_policy(None))
        self.assertEqual(first, second)
        self.assertEqual(first.question, "Compare HOST_1 with HOST_2")
        self.assertEqual([item.token for item in first.placeholders], ["HOST_1", "HOST_2"])

    def test_placeholders_carry_no_values(self) -> None:
        self.assertEqual([field for field in Placeholder.__dataclass_fields__], ["token", "masking_class", "kind"])
        result = mask_model_input(question=f"token={SECRET_TOKEN}", context=context(),
                                  policy=parse_masking_policy(None))
        listed = json.dumps([item.__dict__ for item in result.placeholders])
        for value in (SECRET_TOKEN, "payroll-db01", "10.20.30.40", "jdoe"):
            self.assertNotIn(value, listed)

    def test_secrets_are_removed_and_never_reused(self) -> None:
        question = (f"Authorization: Bearer {SECRET_TOKEN} and password={SECRET_TOKEN} then {JWT} "
                    "and https://svc:hunter2-synthetic@payroll-db01.corp.acme.test/x and AKIAABCDEFGHIJKLMNOP")
        data = context()
        data["tool_results"]["asset_evidence"]["items"][0]["api_key"] = "plain-synthetic-key-value"
        data["evidence"][0]["summary"] += "\n" + PRIVATE_KEY
        result = mask_model_input(question=question, context=data, policy=parse_masking_policy(None))
        text = masked_text(result)
        for value in (SECRET_TOKEN, JWT, "hunter2-synthetic", "AKIAABCDEFGHIJKLMNOP", "plain-synthetic-key-value",
                      "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEAsynthetic"):
            self.assertNotIn(value, text)
        secrets = [item for item in result.placeholders if item.masking_class == "secrets"]
        self.assertGreaterEqual(len(secrets), 7)
        self.assertEqual(len({item.token for item in secrets}), len(secrets), "every secret gets its own number")
        self.assertTrue(all(item.kind for item in secrets))
        self.assertEqual(result.context["tool_results"]["asset_evidence"]["items"][0]["api_key"],
                         next(item.token for item in secrets if item.kind == "credential-field"))

    def test_secrets_are_masked_whatever_the_policy_masks(self) -> None:
        everything_off = policy(**{name: False for name in MASKING_CLASSES if name not in LOCKED_CLASSES})
        result = mask_model_input(question=f"password: {SECRET_TOKEN}", context={}, policy=everything_off)
        self.assertNotIn(SECRET_TOKEN, result.question)
        self.assertRegex(result.question, r"SECRET_1")

    def test_public_identifiers_and_facts_stay_readable(self) -> None:
        result = mask_model_input(question="Explain CVE-2024-3094", context=context(),
                                  policy=parse_masking_policy(None))
        text = masked_text(result)
        for value in ("CVE-2024-3094", "CWE-506", "fnd_" + "a" * 32, "adv_" + "b" * 32,
                      "deterministic-findings-risk-engine", "86e7968f717e7909", "xz-utils"):
            self.assertIn(value, text)
        component = result.context["tool_results"]["component_inventory"]["items"][0]
        self.assertEqual((component["version"], component["fixed_version"]), ("5.6.0.1", "5.6.1.2"))
        item = result.context["tool_results"]["asset_evidence"]["items"][0]
        self.assertEqual((item["category"], item["risk_score"]), ("server", 70))
        self.assertEqual(result.context["data_state"], "live")
        self.assertIn("upgrade to 5.6.1.", result.context["evidence"][1]["summary"])

    def test_a_known_identifier_is_masked_even_inside_a_fact(self) -> None:
        data = context()
        data["tool_results"]["component_inventory"]["items"][0]["version"] = "10.20.30.40"
        data["evidence"][1]["finding_id"] = "finding-payroll-db01"
        result = mask_model_input(question="q", context=data, policy=parse_masking_policy(None))
        component = result.context["tool_results"]["component_inventory"]["items"][0]
        self.assertEqual((component["version"], component["fixed_version"]), ("IP_PRIV_1", "5.6.1.2"))
        self.assertEqual(result.context["evidence"][1]["finding_id"], "finding-HOST_1")

    def test_a_disabled_class_stays_readable_unless_another_masked_class_claims_it(self) -> None:
        result = mask_model_input(question="Status of payroll-db01 at 10.20.30.40?", context=context(),
                                  policy=policy(hostnames=False, ip_addresses=False))
        self.assertIn("10.20.30.40", result.question)
        self.assertNotIn("payroll-db01", masked_text(result), "the asset identifier class still masks it")
        self.assertRegex(result.question, r"ASSET_\d+")
        self.assertIn("corp.acme.test", masked_text(result), "a free-text host name stays readable")
        self.assertNotIn("hostnames", {item.masking_class for item in result.placeholders})

    def test_operator_terms_are_masked(self) -> None:
        parsed = parse_masking_policy({"version": POLICY_VERSION, "operator_terms": ["Project Falcon"]})
        result = mask_model_input(question="Is project falcon affected?", context={"note": "PROJECT FALCON rollout"},
                                  policy=parsed)
        self.assertEqual(result.question, "Is TERM_1 affected?")
        self.assertEqual(result.context, {"note": "TERM_1 rollout"})

    def test_known_identifiers_are_masked_without_a_pattern(self) -> None:
        result = mask_model_input(question="What about Blue Wing?", context={"text": "blue wing printers"},
                                  policy=parse_masking_policy(None),
                                  known=[("site_names", "Blue Wing"), ("asset_identifiers", "zz")])
        self.assertEqual(result.question, "What about SITE_1?")
        self.assertEqual(result.context["text"], "SITE_1 printers")

    def test_short_identifiers_are_masked_only_as_whole_values(self) -> None:
        result = mask_model_input(question="a fix", context={"asset_id": "a7", "note": "a7 is a7x"},
                                  policy=parse_masking_policy(None))
        self.assertEqual(result.context["asset_id"], "ASSET_1")
        self.assertEqual(result.context["note"], "a7 is a7x")
        self.assertEqual(result.question, "a fix")

    def test_identifiers_in_keys_are_masked(self) -> None:
        result = mask_model_input(question="q", context={"by_asset": {"payroll-db01": 3}, "asset_id": "payroll-db01"},
                                  policy=parse_masking_policy(None))
        self.assertEqual(result.context, {"asset_id": "ASSET_1", "by_asset": {"ASSET_1": 3}})

    def test_placeholder_lookalikes_in_input_are_masked_too(self) -> None:
        result = mask_model_input(question="Is HOST_1 the same as payroll-db01.corp.acme.test?", context={},
                                  policy=parse_masking_policy(None))
        self.assertEqual(result.question, "Is RESERVED_1 the same as HOST_1?")
        self.assertEqual([(item.token, item.masking_class) for item in result.placeholders],
                         [("RESERVED_1", "reserved"), ("HOST_1", "hostnames")])

    def test_ipv6_and_networks_keep_their_class(self) -> None:
        result = mask_model_input(question="Route 10.1.0.0/16 via fd00::1 and 2001:db8::5 and 1.2.3.0/24",
                                  context={}, policy=parse_masking_policy(None))
        self.assertEqual(result.question, "Route NET_PRIV_1/16 via IP_PRIV_1 and IP_PRIV_2 and NET_PUB_1/24")

    def test_the_input_is_not_modified(self) -> None:
        data = context()
        before = copy.deepcopy(data)
        mask_model_input(question="q payroll-db01", context=data, policy=parse_masking_policy(None))
        self.assertEqual(data, before)

    def test_unserializable_input_is_refused(self) -> None:
        data: dict = {}
        data["self"] = data
        with self.assertRaises(MaskingRefused) as refused:
            mask_model_input(question="q", context=data, policy=parse_masking_policy(None))
        self.assertEqual(refused.exception.code, "masking_input_invalid")

    def test_serialization_matches_the_provider_boundary(self) -> None:
        self.assertEqual(serialize_model_context({"b": 1, "a": [None, "x"]}), '{"a":[null,"x"],"b":1}')

    def test_a_value_left_in_place_fails_closed(self) -> None:
        with patch.object(ai_masking, "_replace_values", side_effect=lambda text, state: text):
            with self.assertRaises(MaskingRefused) as refused:
                mask_model_input(question="Why is payroll-db01 at risk?", context=context(),
                                 policy=parse_masking_policy(None))
        self.assertEqual(refused.exception.code, "masking_verification_failed")
        self.assertNotIn("payroll-db01", str(refused.exception))

    def test_a_secret_left_in_place_fails_closed(self) -> None:
        with patch.object(ai_masking, "_strip_secrets", side_effect=lambda text, key, state: text):
            with self.assertRaises(MaskingRefused) as refused:
                mask_model_input(question=f"password={SECRET_TOKEN}", context={}, policy=parse_masking_policy(None))
        self.assertEqual(refused.exception.code, "masking_verification_failed")
        self.assertNotIn(SECRET_TOKEN, str(refused.exception))

    def test_class_counts_and_unmasked_classes_are_reported(self) -> None:
        result = mask_model_input(question="payroll-db01.corp.acme.test 10.20.30.40", context={},
                                  policy=policy(usernames=False))
        self.assertEqual(result.class_counts, {"hostnames": 1, "ip_addresses": 1})
        self.assertEqual(result.unmasked_classes, ("usernames",))

    def test_a_url_credential_keeps_its_host_masked_separately(self) -> None:
        result = mask_model_input(question="connect https://svc:hunter2-synthetic@payroll-db01.corp.acme.test/x",
                                  context={}, policy=parse_masking_policy(None))
        self.assertEqual(result.question, "connect https://SECRET_1@HOST_1/x")
        self.assertEqual([(item.token, item.masking_class, item.kind) for item in result.placeholders],
                         [("SECRET_1", "secrets", "url-credential"), ("HOST_1", "hostnames", None)])

    def test_a_secret_already_replaced_is_not_replaced_again(self) -> None:
        result = mask_model_input(question=f"private_key: {PRIVATE_KEY}", context={},
                                  policy=parse_masking_policy(None))
        self.assertEqual(result.question, "private_key: SECRET_1")
        self.assertEqual([(item.token, item.kind) for item in result.placeholders], [("SECRET_1", "private-key")])

    def test_numbers_in_secret_fields_are_secrets(self) -> None:
        result = mask_model_input(question="q", context={"password": 482913, "pin": 7, "risk_score": 70},
                                  policy=parse_masking_policy(None))
        self.assertEqual(result.context, {"password": "SECRET_1", "pin": 7, "risk_score": 70})

    def test_identifiers_are_matched_only_as_whole_words(self) -> None:
        result = mask_model_input(question="acme, myacme, acme_x and acme-labs", context={},
                                  policy=parse_masking_policy(None), known=[("site_names", "acme")])
        self.assertEqual(result.question, "SITE_1, myacme, acme_x and SITE_1-labs")

    def test_a_closed_vocabulary_code_stays_readable_when_an_identifier_shares_it(self) -> None:
        result = mask_model_input(question="Which server?",
                                  context={"asset_id": "server", "category": "server", "note": "server room"},
                                  policy=parse_masking_policy(None))
        self.assertEqual(result.context, {"asset_id": "ASSET_1", "category": "server", "note": "ASSET_1 room"})
        self.assertEqual(result.question, "Which ASSET_1?")


class SecretKeyTests(unittest.TestCase):
    """Secrets under prefixed names and inside credential objects are removed (review finding I-1)."""

    def test_prefixed_secret_names_in_free_text_are_masked(self) -> None:
        for text, value in (("export AWS_SECRET_ACCESS_KEY=SyntheticValue0001 now", "SyntheticValue0001"),
                            ("set db_password=synthetic-pw-1 now", "synthetic-pw-1"),
                            ('use "admin-api-key": "synthetic-pw-2"', "synthetic-pw-2")):
            with self.subTest(text=text):
                result = mask_model_input(question=text, context={}, policy=parse_masking_policy(None))
                self.assertNotIn(value, result.question)
                self.assertIn("SECRET_1", result.question)

    def test_prefixed_secret_field_names_are_masked(self) -> None:
        result = mask_model_input(question="q", context={
            "db_password": "synthetic-pw-3", "admin_password": "synthetic-pw-4", "auth_token": "synthetic-pw-5",
            "aws_secret_access_key": "synthetic-pw-6", "backup_pin": 7}, policy=parse_masking_policy(None))
        # The provider serialization sorts keys, so secrets are numbered in key order.
        self.assertEqual(result.context, {"admin_password": "SECRET_1", "auth_token": "SECRET_2",
                                          "aws_secret_access_key": "SECRET_3", "db_password": "SECRET_4",
                                          "backup_pin": 7})

    def test_everything_inside_a_credential_object_is_masked(self) -> None:
        result = mask_model_input(question="q", context={"credentials": {
            "username": "synthetic-user", "value": "synthetic-pw-7", "pin": 4321, "enabled": True,
            "history": ["synthetic-pw-8", {"note": "synthetic-pw-9"}]}}, policy=parse_masking_policy(None))
        text = masked_text(result)
        for value in ("synthetic-user", "synthetic-pw-7", "4321", "synthetic-pw-8", "synthetic-pw-9"):
            self.assertNotIn(value, text, value)
        inner = result.context["credentials"]
        self.assertRegex(inner["value"], r"^SECRET_\d+$")
        self.assertRegex(inner["pin"], r"^SECRET_\d+$")
        self.assertIs(inner["enabled"], True)
        self.assertRegex(inner["history"][1]["note"], r"^SECRET_\d+$")

    def test_camel_case_and_short_secret_field_names_are_masked(self) -> None:
        names = ("authToken", "accessToken", "clientSecret", "secretKey", "pwd", "pass", "DB_PASS", "dbPassword")
        result = mask_model_input(question="q", context={name: f"synthetic-val-{index}"
                                                         for index, name in enumerate(names)},
                                  policy=parse_masking_policy(None))
        for name in names:
            self.assertRegex(result.context[name], r"^SECRET_\d+$", name)

    def test_camel_case_and_short_secret_names_in_free_text_are_masked(self) -> None:
        result = mask_model_input(question="dbPassword=synthval1 and authToken: synthval2 and DB_PASS=synthval3",
                                  context={}, policy=parse_masking_policy(None))
        self.assertEqual(result.question, "dbPassword=SECRET_1 and authToken: SECRET_2 and DB_PASS=SECRET_3")

    def test_ordinary_words_ending_like_secret_names_stay_readable(self) -> None:
        text = "bypass: none, first pass: done, passwordHint: blue"
        self.assertEqual(mask_model_input(question=text, context={}, policy=parse_masking_policy(None)).question, text)

    def test_long_text_is_masked_in_linear_time(self) -> None:
        import time
        for text in ("a-" * 30000, "a." * 30000, "aB_" * 20000, "x_" * 30000):
            with self.subTest(sample=text[:6]):
                started = time.perf_counter()
                mask_model_input(question="q", context={"note": text}, policy=parse_masking_policy(None))
                self.assertLess(time.perf_counter() - started, 2.0)

    def test_credential_metadata_stays_readable(self) -> None:
        data = {"credential_status": "active", "credential_id": "cred-17", "publisher_key_id": "pk-3",
                "token_count": 12}
        result = mask_model_input(question="q", context=data, policy=parse_masking_policy(None))
        self.assertEqual(result.context, data)

    def test_credential_and_authorization_names_in_free_text_are_masked(self) -> None:
        # The free-text name grammar matches the field grammar: these names are secrets as fields too (N1).
        for name in ("db_credential", "awsCredentials", "credentials", "proxy_authorization", "proxyAuthorization",
                     "db-authorization"):
            with self.subTest(name=name):
                self.assertTrue(ai_masking._is_secret_key(name))
                result = mask_model_input(question=f"set {name}=synthval-n1, then", context={},
                                          policy=parse_masking_policy(None))
                self.assertEqual(result.question, f"set {name}=SECRET_1, then")

    def test_free_text_and_field_secret_name_grammars_agree(self) -> None:
        for name in ("db_credential", "awsCredentials", "proxyAuthorization", "dbPassword", "DB_PASS",
                     "credential_status", "credentialHint", "authorization_mode", "passwordHint", "bypass",
                     "token_count"):
            with self.subTest(name=name):
                result = mask_model_input(question=f"{name}: synthval-n1", context={"note": f"{name}: synthval-n1"},
                                          policy=parse_masking_policy(None))
                field = mask_model_input(question="q", context={name: "synthval-n1"},
                                         policy=parse_masking_policy(None))
                field_secret = field.context[name] != "synthval-n1"
                self.assertEqual("synthval-n1" not in result.question, field_secret)
                self.assertEqual("synthval-n1" not in result.context["note"], field_secret)

    def test_credential_and_authorization_metadata_in_free_text_stays_readable(self) -> None:
        text = "credential_status: active, credentialHint: blue, authorization_mode: oauth, token_count: 3"
        self.assertEqual(mask_model_input(question=text, context={}, policy=parse_masking_policy(None)).question,
                         text)

    def test_a_left_credential_or_authorization_value_fails_closed(self) -> None:
        for note in ("db_credential=synthval-n1", "proxyAuthorization: synthval-n1"):
            with self.subTest(note=note):
                with patch.object(ai_masking, "_strip_secrets", side_effect=lambda text, key, state, *rest: text), \
                        self.assertRaises(MaskingRefused) as refused:
                    mask_model_input(question="q", context={"note": note}, policy=parse_masking_policy(None))
                self.assertEqual(refused.exception.code, "masking_verification_failed")
                self.assertNotIn("synthval", str(refused.exception))

    # Quoted (JSON-style) and unquoted authorization fields in free text. ``synthopaque`` values hold no digit,
    # so only the authorization grammar, not the bearer-token pattern, can find them.
    QUOTED_AUTHORIZATION_FORMS = (
        ('{"authorization": "synthopaque-w"}', '{"authorization": SECRET_1}'),
        ('{"Authorization":"synthopaque-w"}', '{"Authorization":SECRET_1}'),
        ('{"Authorization": "Basic synthopaque-w"}', '{"Authorization": SECRET_1}'),
        ('{"authorization": "Negotiate synth opaque-w"}', '{"authorization": SECRET_1}'),
        ("{'authorization': 'synthopaque-w'}", "{'authorization': SECRET_1}"),
        ('"proxyAuthorization" : "synthopaque-w",', '"proxyAuthorization" : SECRET_1,'),
        ('"db-authorization"="synthopaque-w"', '"db-authorization"=SECRET_1'),
        ('"authorization": synthopaque-w,', '"authorization": SECRET_1,'),
        ('authorization = "synthopaque-w"', "authorization = SECRET_1"),
        ('{"authorization": "synth\\"opaque-w"}', '{"authorization": SECRET_1}'),
        ('{"authorization": "synthopaque-w', '{"authorization": SECRET_1'),
        ('{\\"authorization\\": \\"synth opaque-w\\"}', '{\\"authorization\\": SECRET_1}'),
    )
    UNQUOTED_AUTHORIZATION_FORMS = (
        ("authorization: synthopaque-w", "authorization: SECRET_1"),
        ("Authorization=Basic synthopaque-w", "Authorization=SECRET_1"),
        ("proxyAuthorization: synthopaque-w, then", "proxyAuthorization: SECRET_1, then"),
        ("AUTHORIZATION:synthopaque-w", "AUTHORIZATION:SECRET_1"),
    )

    def test_a_quoted_authorization_field_in_free_text_is_masked(self) -> None:
        for text, expected in self.QUOTED_AUTHORIZATION_FORMS:
            with self.subTest(text=text):
                result = mask_model_input(question=text, context={"note": text}, policy=parse_masking_policy(None))
                self.assertEqual(result.question, expected)
                self.assertEqual(result.context["note"], expected.replace("SECRET_1", "SECRET_2"))
                self.assertNotIn("opaque", masked_text(result))
                self.assertEqual([item.kind for item in result.placeholders], ["authorization", "authorization"])

    def test_an_unquoted_authorization_field_in_free_text_stays_masked(self) -> None:
        for text, expected in self.UNQUOTED_AUTHORIZATION_FORMS:
            with self.subTest(text=text):
                result = mask_model_input(question=text, context={"note": text}, policy=parse_masking_policy(None))
                self.assertEqual(result.question, expected)
                self.assertEqual(result.context["note"], expected.replace("SECRET_1", "SECRET_2"))
                self.assertNotIn("opaque", masked_text(result))

    def test_quoted_authorization_metadata_stays_readable(self) -> None:
        text = '{"authorization_mode": "oauth", "authorizationHint": "see docs"}'
        result = mask_model_input(question=text, context={"note": text}, policy=parse_masking_policy(None))
        self.assertEqual(result.question, text)
        self.assertEqual(result.context["note"], text)
        self.assertEqual(result.placeholders, ())

    def test_a_left_quoted_or_unquoted_authorization_value_fails_closed(self) -> None:
        for text, _ in (*self.QUOTED_AUTHORIZATION_FORMS, *self.UNQUOTED_AUTHORIZATION_FORMS):
            for where in ("question", "context"):
                with self.subTest(text=text, where=where):
                    question, data = (text, {}) if where == "question" else ("q", {"note": text})
                    with patch.object(ai_masking, "_strip_secrets",
                                      side_effect=lambda text, key, state, *rest: text), \
                            self.assertRaises(MaskingRefused) as refused:
                        mask_model_input(question=question, context=data, policy=parse_masking_policy(None))
                    self.assertEqual(refused.exception.code, "masking_verification_failed")
                    self.assertNotIn("opaque", str(refused.exception))

    def test_a_prefixed_or_nested_secret_left_in_place_fails_closed(self) -> None:
        for data in ({"db_password": "synthetic-pw-10"}, {"credentials": {"value": "synthetic-pw-11"}},
                     {"note": "db_password=synthetic-pw-12"}):
            with self.subTest(data=data):
                with patch.object(ai_masking, "_strip_secrets", side_effect=lambda text, key, state, *rest: text), \
                        self.assertRaises(MaskingRefused) as refused:
                    mask_model_input(question="q", context=data, policy=parse_masking_policy(None))
                self.assertEqual(refused.exception.code, "masking_verification_failed")
                self.assertNotIn("synthetic-pw", str(refused.exception))


class FreeTextAddressTests(unittest.TestCase):
    """Common free-text address and host forms are found (review finding I-2)."""

    def mask(self, question: str) -> str:
        return mask_model_input(question=question, context={}, policy=parse_masking_policy(None)).question

    def test_a_sentence_final_period_does_not_hide_an_address(self) -> None:
        self.assertEqual(self.mask("Why is host 192.168.1.20. exposed?"), "Why is host IP_PRIV_1. exposed?")
        self.assertEqual(self.mask("mac aa:bb:cc:dd:ee:ff. there"), "mac MAC_1. there")
        self.assertEqual(self.mask("see 001a.2b3c.4d5e."), "see MAC_1.")

    def test_an_ipv4_mapped_ipv6_address_is_one_private_address(self) -> None:
        self.assertEqual(self.mask("see ::ffff:10.0.0.1 now"), "see IP_PRIV_1 now")
        # Text that is not an address is never cut into an address and a readable tail.
        for text in ("see ::ffff:10.0.0.256 now", "see ::ffff:10.0.0.1234 now"):
            self.assertEqual(self.mask(text), text)

    def test_host_names_with_underscores_are_masked(self) -> None:
        self.assertEqual(self.mask("my_host.corp.example.com and _ldap._tcp.dc.corp.example.com"),
                         "HOST_1 and HOST_2")

    def test_leading_zero_addresses_are_masked(self) -> None:
        self.assertEqual(self.mask("reach 010.0.0.1 now"), "reach IP_PRIV_1 now")

    def test_an_invalid_prefix_length_does_not_hide_the_address(self) -> None:
        self.assertEqual(self.mask("nets 10.0.0.1/240 and 10.0.0.2/33"), "nets IP_PRIV_1/240 and IP_PRIV_2/33")

    def test_a_version_like_text_outside_address_range_stays_readable(self) -> None:
        self.assertEqual(self.mask("upgrade to 1.2.3.400 now"), "upgrade to 1.2.3.400 now")

    def test_unclaimed_free_text_forms_are_found_by_verification(self) -> None:
        for question in ("host 192.168.1.20.", "mac aa:bb:cc:dd:ee:ff.", "my_host.corp.example.com",
                         "reach 010.0.0.1", "see ::ffff:10.0.0.1"):
            with self.subTest(question=question), \
                    patch.object(ai_masking, "_harvest", side_effect=lambda text, key, state: text), \
                    self.assertRaises(MaskingRefused):
                mask_model_input(question=question, context={}, policy=parse_masking_policy(None))


class CaseFoldingTests(unittest.TestCase):
    """Known values and terms with non-ASCII letters are masked, and a lookup miss is a refusal (I-3)."""

    def test_sharp_s_and_dotted_capital_i_are_masked(self) -> None:
        for known, texts in (("Hauptstraße", ("Hauptstraße", "HAUPTSTRASSE", "hauptstrasse")),
                             ("İstanbul", ("İstanbul",))):
            for text in texts:
                with self.subTest(known=known, text=text):
                    result = mask_model_input(question=f"Is {text} ok?", context={"note": text},
                                              policy=parse_masking_policy(None), known=[("site_names", known)])
                    self.assertEqual(result.question, "Is SITE_1 ok?")
                    self.assertEqual(result.context, {"note": "SITE_1"})

    def test_a_dotless_i_spelling_matched_by_case_is_masked(self) -> None:
        for kwargs, token in (({"known": [("site_names", "ıstanbul")]}, "SITE_1"),
                              ({"policy": parse_masking_policy({"version": POLICY_VERSION,
                                                                "operator_terms": ["ıstanbul"]})}, "TERM_1")):
            with self.subTest(token=token):
                result = mask_model_input(question="Is Istanbul ok?", context={"note": "Istanbul"},
                                          **{"policy": parse_masking_policy(None), **kwargs})
                self.assertEqual(result.question, f"Is {token} ok?")
                self.assertEqual(result.context, {"note": token})

    def test_a_lookup_miss_is_a_value_free_refusal(self) -> None:
        state = ai_masking._State(parse_masking_policy(None))
        ai_masking._claim(state, "site_names", "Synthetic Place")
        ai_masking._prepare(state)
        state.forms.clear()
        with self.assertRaises(MaskingRefused) as refused:
            ai_masking._replace_values("at Synthetic Place", state)
        self.assertEqual(refused.exception.code, "masking_verification_failed")
        self.assertNotIn("Synthetic", str(refused.exception))


class PackageFactTests(unittest.TestCase):
    """A host-name or address guess never rewrites a package fact the Advisor cites (review finding I-4)."""

    def test_a_dotted_package_name_in_the_question_keeps_component_facts_readable(self) -> None:
        data = {"component_name": "com.fasterxml.jackson.core",
                "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9",
                "items": [{"package_name": "zope.interface"}, {"observed_name": "ruamel.yaml"}]}
        result = mask_model_input(question="Upgrade com.fasterxml.jackson.core, zope.interface and ruamel.yaml?",
                                  context=copy.deepcopy(data), policy=parse_masking_policy(None))
        self.assertEqual(result.context, data)
        self.assertEqual(result.question, "Upgrade com.fasterxml.jackson.core, zope.interface and ruamel.yaml?")
        self.assertNotIn("hostnames", result.class_counts)

    def test_a_package_named_only_inside_a_purl_keeps_the_purl_readable(self) -> None:
        data = {"purl": "pkg:maven/org.example.lib/lib-core@1.0"}
        result = mask_model_input(question="Upgrade org.example.lib?", context=copy.deepcopy(data),
                                  policy=parse_masking_policy(None))
        self.assertEqual(result.context, data)
        self.assertEqual(result.question, "Upgrade org.example.lib?")

    def test_a_version_in_the_question_keeps_version_facts_readable(self) -> None:
        data = {"fixed_version": "1.2.3.4", "summary": "fixed in 1.2.3.4"}
        result = mask_model_input(question="Is 1.2.3.4 fixed?", context=copy.deepcopy(data),
                                  policy=parse_masking_policy(None))
        self.assertEqual(result.context, data)
        self.assertEqual(result.question, "Is 1.2.3.4 fixed?")

    def test_a_real_host_name_is_still_masked_next_to_package_facts(self) -> None:
        result = mask_model_input(question="Does db01.corp.example.test run zope.interface?",
                                  context={"package_name": "zope.interface", "note": "on db01.corp.example.test"},
                                  policy=parse_masking_policy(None))
        self.assertEqual(result.question, "Does HOST_1 run zope.interface?")
        self.assertEqual(result.context, {"package_name": "zope.interface", "note": "on HOST_1"})

    def test_a_known_identifier_named_like_a_package_is_still_masked(self) -> None:
        result = mask_model_input(question="q", context={"component_name": "zope.interface"},
                                  policy=parse_masking_policy(None), known=[("hostnames", "zope.interface")])
        self.assertEqual(result.context, {"component_name": "HOST_1"})


class VerificationTests(unittest.TestCase):
    """Each verification check fails closed on its own, with the other checks unable to see the value."""

    def refused(self, *, question: str = "q", context: dict, known=(), terms=()) -> MaskingRefused:  # noqa: ANN001
        parsed = parse_masking_policy({"version": POLICY_VERSION, "operator_terms": list(terms)})
        with self.assertRaises(MaskingRefused) as refused:
            mask_model_input(question=question, context=context, policy=parsed, known=known)
        self.assertEqual((refused.exception.code, refused.exception.status), ("masking_verification_failed", 500))
        return refused.exception

    def test_a_left_operator_term_is_found_by_the_value_pattern(self) -> None:
        with patch.object(ai_masking, "_replace_values", side_effect=lambda text, state: text):
            refusal = self.refused(context={"note": "Project Falcon rollout"}, terms=["Project Falcon"])
        self.assertNotIn("Falcon", str(refusal))

    def test_a_left_short_identifier_is_found_as_a_whole_value(self) -> None:
        with patch.object(ai_masking, "_replace_values", side_effect=lambda text, state: text):
            self.refused(context={"note": "zz"}, known=[("asset_identifiers", "zz")])

    def test_an_unclaimed_address_is_found_by_the_patterns(self) -> None:
        with patch.object(ai_masking, "_harvest", side_effect=lambda text, key, state: text):
            self.refused(context={"note": "reach 10.20.30.40"})

    def test_an_unclaimed_identifier_field_is_found_by_its_key(self) -> None:
        with patch.object(ai_masking, "_harvest", side_effect=lambda text, key, state: text):
            self.refused(context={"asset_id": "zzqq"})


if __name__ == "__main__":
    unittest.main()
