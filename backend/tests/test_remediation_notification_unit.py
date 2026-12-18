"""Unit tests for remediation notifications that need no database.

Covers the strict event and request contracts, redaction of untrusted text,
fixed-template rendering with HTML escaping, the bounded retry schedule, the
explicitly fake transport and the proposed migration's schema contract.
"""

from __future__ import annotations

import html
import unittest
from datetime import datetime, timezone

from pydantic import ValidationError

from app.remediation_notification_contracts import (
    EVENT_TYPES,
    MAX_ATTEMPTS,
    RETRY_BACKOFF_SECONDS,
    PreviewRequest,
    RecipientAddRequest,
    RemediationEventInput,
    SettingsUpdateRequest,
    backoff_after,
)
from app.remediation_notification_render import (
    TEMPLATE_VERSION,
    redact_text,
    render,
    sample_facts,
    sanitize_facts,
)
from app.remediation_notification_transport import (
    FakeNotificationTransport,
    NotificationMessage,
    TransportFailure,
    require_fake_transport,
)

FINDING = "fnd_" + "a" * 32
WORK = "fwi_" + "b" * 32
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)


def event(**overrides):
    payload = {
        "site_id": "site-a",
        "event_type": "work_owner_changed",
        "source_id": WORK,
        "source_revision": 2,
        "occurred_at": NOW,
        "facts": {"finding_id": FINDING, "work_item_id": WORK, "owner_kind": "team", "owner_label": "Blue team"},
    }
    payload.update(overrides)
    return RemediationEventInput(**payload)


class EventContractTests(unittest.TestCase):
    def test_every_event_type_has_valid_sample_facts(self) -> None:
        for event_type in EVENT_TYPES:
            facts = sample_facts(event_type)
            parsed = RemediationEventInput(site_id="site-a", event_type=event_type, source_id=WORK,
                                           source_revision=1, occurred_at=NOW, facts=facts)
            self.assertEqual(parsed.event_type, event_type)

    def test_facts_are_strict_per_event_type(self) -> None:
        with self.assertRaises(ValidationError):
            event(facts={"finding_id": FINDING, "work_item_id": WORK, "owner_kind": "team",
                         "owner_label": "x", "note": "free text is never accepted"})
        with self.assertRaises(ValidationError):
            event(event_type="work_status_changed",
                  facts={"finding_id": FINDING, "work_item_id": WORK, "from_status": "open", "to_status": "exploded"})
        with self.assertRaises(ValidationError):
            event(facts={"finding_id": "fnd_short", "work_item_id": WORK, "owner_kind": "team", "owner_label": "x"})

    def test_unknown_event_type_site_and_revision_are_refused(self) -> None:
        with self.assertRaises(ValidationError):
            event(event_type="credential_rotated")
        with self.assertRaises(ValidationError):
            event(site_id="site a/../b")
        with self.assertRaises(ValidationError):
            event(source_revision=0)
        with self.assertRaises(ValidationError):
            event(occurred_at=datetime(2026, 12, 15, 12, 0))  # naive time is ambiguous

    def test_dedup_key_depends_only_on_site_type_source_and_revision(self) -> None:
        first = event()
        same = event(facts={"finding_id": FINDING, "work_item_id": WORK, "owner_kind": "person", "owner_label": "Other"})
        self.assertEqual(first.dedup_key(), same.dedup_key())
        self.assertNotEqual(first.dedup_key(), event(source_revision=3).dedup_key())
        self.assertNotEqual(first.dedup_key(), event(site_id="site-b").dedup_key())
        self.assertRegex(first.dedup_key(), r"^[0-9a-f]{64}$")


class RequestContractTests(unittest.TestCase):
    def test_settings_require_unique_known_event_types_and_a_revision(self) -> None:
        parsed = SettingsUpdateRequest(enabled=True, event_types=["work_status_changed"], expected_revision=0)
        self.assertEqual(parsed.event_types, ["work_status_changed"])
        for bad in ({"enabled": True, "event_types": ["work_status_changed", "work_status_changed"], "expected_revision": 1},
                    {"enabled": True, "event_types": ["anything"], "expected_revision": 1},
                    {"enabled": "yes", "event_types": [], "expected_revision": 1},
                    {"enabled": True, "event_types": [], "expected_revision": -1},
                    {"enabled": True, "event_types": [], "expected_revision": 1, "webhook_url": "https://x"}):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                SettingsUpdateRequest(**bad)

    def test_recipients_are_operator_accounts_on_the_in_app_channel_only(self) -> None:
        RecipientAddRequest(operator_id="opr_" + "1" * 32, expected_revision=1)
        for bad in ({"operator_id": "someone@example.test", "expected_revision": 1},
                    {"operator_id": "opr_" + "1" * 32, "channel": "email", "expected_revision": 1},
                    {"operator_id": "opr_" + "1" * 32, "channel": "webhook", "expected_revision": 1}):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                RecipientAddRequest(**bad)

    def test_preview_names_exactly_one_subject(self) -> None:
        PreviewRequest(event_type="work_item_created")
        PreviewRequest(event_id="rne_" + "c" * 32)
        with self.assertRaises(ValidationError):
            PreviewRequest()
        with self.assertRaises(ValidationError):
            PreviewRequest(event_type="work_item_created", event_id="rne_" + "c" * 32)


class RedactionTests(unittest.TestCase):
    def test_contact_details_links_and_secrets_are_redacted(self) -> None:
        cases = {
            "mail ops@example.test now": ("[redacted:email]", "email"),
            "see https://evil.example/reset?a=1": ("[redacted:link]", "link"),
            "see www.evil.example": ("[redacted:link]", "link"),
            "password=hunter2hunter2": ("[redacted:secret]", "secret"),
            "the password is hunter2": ("[redacted:secret]", "secret"),
            "Bearer abcdefabcdefabcdef": ("[redacted:secret]", "secret"),
            "key AKIA0123456789ABCDEF0123456789abcdef": ("[redacted:secret]", "secret"),
        }
        for raw, (marker, kind) in cases.items():
            with self.subTest(raw=raw):
                value, kinds = redact_text(raw, maximum=120)
                self.assertIn(marker, value)
                self.assertIn(kind, kinds)

    def test_a_secret_after_a_linking_word_is_removed(self) -> None:
        for raw in ("the password is hunter2", "token: abc123def", "api key = s3cr3t-value"):
            with self.subTest(raw=raw):
                value, kinds = redact_text(raw, maximum=120)
                self.assertNotRegex(value, r"hunter2|abc123def|s3cr3t")
                self.assertIn("secret", kinds)

    def test_auth_headers_and_quoted_secret_values_are_redacted_completely(self) -> None:
        for raw in (
            "Authorization: Bearer syntheticLettersOnlyValue",
            "Proxy-Authorization = Basic syntheticBasicValue",
            "Authorization Bearer syntheticToken",
            "Authorization: Digest syntheticToken",
            'Authorization: Digest username="synthetic username", response="synthetic response"',
            "Proxy Authorization Negotiate synthetic multiword value",
            "Authorization: Custom synthetic arbitrary scheme parameters",
            '"Authorization": "Bearer syntheticToken"',
            'Authorization: "Bearer synthetic multiword value"',
            'token="synthetic multiword value"',
            "password is 'synthetic multiword value'",
            r'token="synthetic \"quoted\" value"',
            'token="synthetic unclosed value',
        ):
            with self.subTest(raw=raw):
                value, kinds = redact_text(raw, maximum=120)
                self.assertEqual(value, "[redacted:secret]")
                self.assertEqual(kinds, ["secret"])

    def test_phone_contacts_are_redacted_completely(self) -> None:
        for raw in (
            "+1 (555) 010-1234", "+44 20 7946 0958", "555-0123", "5550101234",
            "(555) 010-1234 ext. 9",
        ):
            with self.subTest(raw=raw):
                value, kinds = redact_text(f"Contact {raw} now", maximum=120)
                self.assertEqual(value, "Contact [redacted:phone] now")
                self.assertEqual(kinds, ["phone"])
        self.assertEqual(redact_text("Team 42", maximum=120), ("Team 42", []))

    def test_control_and_bidirectional_characters_are_removed_and_length_is_bounded(self) -> None:
        value, kinds = redact_text("Blue‮ team\x07\n\tnight" + "x" * 300, maximum=120)
        self.assertNotIn("‮", value)
        self.assertNotIn("\x07", value)
        self.assertNotIn("\n", value)
        self.assertLessEqual(len(value), 120)
        self.assertIn("format", kinds)
        self.assertIn("truncated", kinds)

    def test_plain_labels_are_unchanged(self) -> None:
        self.assertEqual(redact_text("Blue team (night shift)", maximum=120), ("Blue team (night shift)", []))

    def test_sanitize_facts_redacts_only_free_text_fields(self) -> None:
        facts, redactions = sanitize_facts("work_owner_changed", {
            "finding_id": FINDING, "work_item_id": WORK, "owner_kind": "person",
            "owner_label": "<b>ops@example.test</b>"})
        self.assertEqual(facts["finding_id"], FINDING)
        self.assertNotIn("ops@example.test", facts["owner_label"])
        self.assertEqual(redactions, [{"field": "owner_label", "kinds": ["email"]}])


class RenderTests(unittest.TestCase):
    def test_templates_are_fixed_and_html_is_escaped_text(self) -> None:
        facts, _ = sanitize_facts("work_owner_changed", {
            "finding_id": FINDING, "work_item_id": WORK, "owner_kind": "team",
            "owner_label": "<script>alert(1)</script>{{site_id}}"})
        rendered = render("work_owner_changed", facts, site_id="site-a")
        self.assertEqual(rendered["template_version"], TEMPLATE_VERSION)
        self.assertNotIn("<script>", rendered["html"])
        self.assertIn(html.escape("<script>alert(1)</script>"), rendered["html"])
        # Operator text is data: a placeholder inside it is never expanded.
        self.assertIn("{{site_id}}", rendered["text"])
        self.assertNotIn("href", rendered["html"])
        self.assertTrue(rendered["html"].startswith("<p>") and rendered["html"].endswith("</p>"))
        self.assertIn("unverified", rendered["text"])

    def test_every_event_type_renders_its_site_and_finding(self) -> None:
        for event_type in EVENT_TYPES:
            rendered = render(event_type, sample_facts(event_type), site_id="site-z")
            self.assertIn("site-z", rendered["text"])
            self.assertIn("fnd_", rendered["text"])
            self.assertLessEqual(len(rendered["subject"]), 120)

    def test_unknown_event_type_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            render("credential_rotated", {}, site_id="site-a")


class RetryScheduleTests(unittest.TestCase):
    def test_backoff_is_bounded_and_increasing(self) -> None:
        self.assertEqual(MAX_ATTEMPTS, len(RETRY_BACKOFF_SECONDS) + 1)
        self.assertEqual(list(RETRY_BACKOFF_SECONDS), sorted(RETRY_BACKOFF_SECONDS))
        self.assertEqual(backoff_after(1).total_seconds(), RETRY_BACKOFF_SECONDS[0])
        self.assertEqual(backoff_after(99).total_seconds(), RETRY_BACKOFF_SECONDS[-1])


class FakeTransportTests(unittest.TestCase):
    def message(self, delivery_id: str = "rnd_" + "d" * 32, attempt: int = 1) -> NotificationMessage:
        return NotificationMessage(delivery_id=delivery_id, idempotency_key=delivery_id, site_id="site-a",
                                   operator_id="opr_" + "1" * 32, channel="in_app", subject="s", text="t",
                                   html="<p>t</p>", template_version=TEMPLATE_VERSION, attempt=attempt)

    def test_the_fake_transport_accepts_each_idempotency_key_once(self) -> None:
        transport = FakeNotificationTransport()
        transport.send(self.message())
        transport.send(self.message(attempt=2))
        self.assertEqual(len(transport.accepted), 1)
        self.assertEqual(transport.duplicates, 1)

    def test_scripted_failures_use_bounded_codes(self) -> None:
        transport = FakeNotificationTransport(failures=["timeout"])
        with self.assertRaises(TransportFailure) as raised:
            transport.send(self.message())
        self.assertEqual(raised.exception.code, "timeout")
        transport.send(self.message())
        self.assertEqual(len(transport.accepted), 1)
        with self.assertRaises(ValueError):
            TransportFailure("smtp 550 user@example.test unknown")

    def test_only_the_explicitly_fake_transport_is_accepted(self) -> None:
        self.assertIsNone(require_fake_transport(None))
        fake = FakeNotificationTransport()
        self.assertIs(require_fake_transport(fake), fake)

        class LookAlike:
            explicitly_fake = True

            def send(self, message):  # pragma: no cover - never called
                raise AssertionError

        with self.assertRaises(TypeError):
            require_fake_transport(LookAlike())


class ProposedMigrationTests(unittest.TestCase):
    def test_the_proposed_migration_follows_the_current_set_and_parses(self) -> None:
        from app.schema_migrations import discover_migrations, schema_contract

        current = discover_migrations()
        self.assertEqual([m.version for m in current if m.name == "remediation_notifications"], [23])
        self.assertEqual(current[-1].name, "remediation_notifications")
        contract = schema_contract(current)
        for table in ("remediation_notification_settings", "remediation_notification_recipients",
                      "remediation_notification_events", "remediation_notification_deliveries",
                      "remediation_notification_attempts", "remediation_notification_audit"):
            self.assertIn(table, contract.columns)
        # No address, credential or external channel configuration is stored.
        columns = {name for table, defined in contract.columns.items()
                   if table.startswith("remediation_notification_") for name in defined}
        for forbidden in ("email", "address", "url", "webhook", "secret", "password", "credential", "endpoint"):
            self.assertEqual([c for c in columns if forbidden in c], [], forbidden)


def stored_item(**overrides):
    """A work item as ``SqlFindingWorkStore`` loads it back inside the writing transaction."""

    item = {"work_item_id": WORK, "finding_id": FINDING, "site_id": "site-a", "work_status": "open",
            "owner": None, "revision": 1}
    item.update(overrides)
    return item


class WorkEventProducerTests(unittest.TestCase):
    """The server-side producer builds events only from committed work-item state."""

    def test_each_committed_work_change_maps_to_its_typed_event(self) -> None:
        from app.finding_work_store import remediation_event

        created = remediation_event("work_item_created", before=None, after=stored_item(), at=NOW)
        self.assertEqual((created.site_id, created.event_type, created.source_id, created.source_revision),
                         ("site-a", "work_item_created", WORK, 1))
        self.assertEqual(created.facts, {"finding_id": FINDING, "work_item_id": WORK, "work_status": "open"})
        self.assertEqual(created.occurred_at, NOW)

        status = remediation_event("work_status_changed", before=stored_item(revision=2),
                                   after=stored_item(work_status="in_progress", revision=3), at=NOW)
        self.assertEqual(status.source_revision, 3)
        self.assertEqual(status.facts, {"finding_id": FINDING, "work_item_id": WORK, "from_status": "open",
                                        "to_status": "in_progress"})

        owner = remediation_event("work_owner_changed", before=stored_item(),
                                  after=stored_item(owner={"kind": "team", "label": "Blue team",
                                                           "verification": "unverified"}, revision=2), at=NOW)
        self.assertEqual(owner.facts, {"finding_id": FINDING, "work_item_id": WORK, "owner_kind": "team",
                                       "owner_label": "Blue team"})
        # The locked row before the change has stored owner columns, not the loaded projection.
        cleared = remediation_event("work_owner_changed",
                                    before={"work_item_id": WORK, "finding_id": FINDING, "site_id": "site-a",
                                            "work_status": "open", "owner_kind": "team", "owner_label": "Ops",
                                            "revision": 3},
                                    after=stored_item(revision=4), at=NOW)
        self.assertEqual(cleared.facts, {"finding_id": FINDING, "work_item_id": WORK, "owner_kind": None,
                                         "owner_label": None})

    def test_the_identity_is_the_stored_work_item_and_its_new_revision(self) -> None:
        from app.finding_work_store import remediation_event

        first = remediation_event("work_status_changed", before=stored_item(revision=2),
                                  after=stored_item(work_status="blocked", revision=3), at=NOW)
        again = remediation_event("work_status_changed", before=stored_item(revision=2),
                                  after=stored_item(work_status="blocked", revision=3), at=NOW)
        later = remediation_event("work_status_changed", before=stored_item(work_status="blocked", revision=3),
                                  after=stored_item(work_status="open", revision=4), at=NOW)
        self.assertEqual(first.dedup_key(), again.dedup_key())
        self.assertNotEqual(first.dedup_key(), later.dedup_key())

    def test_unchanged_state_and_unknown_types_produce_no_event(self) -> None:
        from app.finding_work_store import remediation_event

        with self.assertRaises(ValueError):
            remediation_event("work_status_changed", before=stored_item(revision=1),
                              after=stored_item(revision=2), at=NOW)
        with self.assertRaises(ValueError):
            remediation_event("work_owner_changed", before=stored_item(revision=1), after=stored_item(revision=2),
                              at=NOW)
        with self.assertRaises(ValueError):
            remediation_event("work_status_changed", before=stored_item(revision=2),
                              after=stored_item(work_status="done", revision=2), at=NOW)
        with self.assertRaises(ValueError):
            remediation_event("verification_recorded", before=None, after=stored_item(), at=NOW)

    def test_notes_references_and_actor_labels_never_reach_event_facts(self) -> None:
        import inspect

        from app import finding_work_store

        parameters = inspect.signature(finding_work_store.remediation_event).parameters
        self.assertEqual(list(parameters), ["event_type", "before", "after", "at"])
        item = stored_item(work_status="in_progress", revision=2, references=[{"reference_label": "OPS-1"}],
                           created_actor_label="alex@example.org", note="call 555-0100")
        built = finding_work_store.remediation_event("work_status_changed", before=stored_item(), after=item, at=NOW)
        self.assertNotIn("OPS-1", repr(built.facts))
        self.assertNotIn("alex", repr(built.facts))
        self.assertNotIn("555", repr(built.facts))


class WorkEventWiringTests(unittest.TestCase):
    """Only committed create, status and owner changes produce events, inside the writing transaction."""

    @staticmethod
    def _methods(module: str, cls: str):
        import ast
        from pathlib import Path

        source = (Path(__file__).resolve().parents[1] / "app" / module).read_text(encoding="utf-8")
        tree = ast.parse(source)
        found = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == cls)
        return source, {node.name: node for node in found.body if isinstance(node, ast.FunctionDef)}

    @staticmethod
    def _notify_calls(node):
        import ast

        return [call for call in ast.walk(node) if isinstance(call, ast.Call)
                and isinstance(call.func, ast.Attribute) and call.func.attr == "_notify"]

    def test_producing_mutations_notify_inside_their_writing_transaction(self) -> None:
        import ast

        _, methods = self._methods("finding_work_store.py", "SqlFindingWorkStore")
        expected = {"create_work_item": "work_item_created", "change_status": "work_status_changed",
                    "change_owner": "work_owner_changed"}
        for name, event_type in expected.items():
            with self.subTest(method=name):
                transactions = [node for node in ast.walk(methods[name]) if isinstance(node, ast.With)]
                self.assertEqual(len(transactions), 1)
                inside = self._notify_calls(transactions[0])
                self.assertEqual(len(inside), 1)
                self.assertEqual(len(self._notify_calls(methods[name])), 1)
                self.assertEqual(inside[0].args[1].value, event_type)
                # The event is recorded after the change and its work history, never before.
                body = transactions[0].body
                notify_index = next(i for i, stmt in enumerate(body) if self._notify_calls(stmt))
                history_index = next(i for i, stmt in enumerate(body) if any(
                    isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr == "_append_event"
                    for c in ast.walk(stmt)))
                self.assertGreater(notify_index, history_index)

    def test_notes_and_references_produce_no_event(self) -> None:
        _, methods = self._methods("finding_work_store.py", "SqlFindingWorkStore")
        for name in ("add_note", "add_reference", "remove_reference"):
            with self.subTest(method=name):
                self.assertEqual(self._notify_calls(methods[name]), [])

    def test_verification_does_not_invent_a_notification_identity(self) -> None:
        # Verification history is keyed by (work item, report revision, sequence); it has no single
        # monotonic per-source revision, so no verification_recorded producer exists yet.
        source, _ = self._methods("verification_store.py", "SqlVerificationStore")
        for marker in ("record_event", "RemediationEventInput", "remediation_notification", "verification_recorded"):
            self.assertNotIn(marker, source)


if __name__ == "__main__":
    unittest.main()
