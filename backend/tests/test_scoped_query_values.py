"""Scoped query value completion: request parsing, statement building and bounds.

These tests need no database. The authorization, revocation and count
behaviour against real PostgreSQL is in ``test_scoped_query_values_postgres``.
"""

from __future__ import annotations

import re
import threading
import unittest

from app import scoped_query_values as sqv
from app.operator_access import OperatorAccessError


def parse(*pairs: tuple[str, str]) -> sqv.ValuesQuery:
    return sqv.parse_request(list(pairs))


class RequestParsingTests(unittest.TestCase):
    def assertRefused(self, pairs: list[tuple[str, str]], code: str) -> OperatorAccessError:
        with self.assertRaises(OperatorAccessError) as caught:
            sqv.parse_request(pairs)
        self.assertEqual((caught.exception.status, caught.exception.code), (400, code))
        return caught.exception

    def test_a_minimal_request_uses_the_default_limit_and_no_prefix(self) -> None:
        query = parse(("entity", "findings"), ("field", "severity"))
        self.assertEqual((query.entity, query.field, query.prefix, query.limit, query.filters),
                         ("findings", "severity", "", sqv.DEFAULT_VALUES, ()))

    def test_only_allowlisted_entities_are_accepted_with_one_answer_for_all_others(self) -> None:
        details = set()
        for entity in ("assets", "operators", "operator_site_grants", "FINDINGS ", "", "findings;drop"):
            details.add(self.assertRefused([("entity", entity), ("field", "severity")], "unsupported_entity").detail)
        # One fixed message: the refusal never echoes or distinguishes the caller's text.
        self.assertEqual(len(details), 1)
        self.assertNotIn("operator", details.pop())

    def test_only_allowlisted_fields_of_the_entity_are_accepted(self) -> None:
        for field in ("title", "description", "suppression_reason", "acknowledged_by", "hostname", "metadata_json",
                      "os", "site_id; --", "severity\x00", "SEVERITY"):
            self.assertRefused([("entity", "findings"), ("field", field)], "unsupported_field")
        for field in ("hostname", "primary_ip", "mac", "metadata_json", "severity", "source_agent_id"):
            self.assertRefused([("entity", "inventory"), ("field", field)], "unsupported_field")
        self.assertEqual(parse(("entity", "inventory"), ("field", "os")).field, "os")

    def test_caller_provided_authorization_and_unknown_parameters_are_refused(self) -> None:
        for name in ("authorized_sites", "operator_id", "administrator", "sites", "role", "sql", "order", "offset",
                     "title"):
            self.assertRefused([("entity", "findings"), ("field", "severity"), (name, "x")], "unsupported_parameter")

    def test_every_parameter_may_appear_only_once(self) -> None:
        self.assertRefused([("entity", "findings"), ("entity", "findings"), ("field", "severity")],
                           "unsupported_parameter")
        self.assertRefused([("entity", "findings"), ("field", "severity"), ("status", "active"),
                            ("status", "resolved")], "unsupported_parameter")

    def test_entity_and_field_are_required(self) -> None:
        self.assertRefused([("field", "severity")], "unsupported_entity")
        self.assertRefused([("entity", "findings")], "unsupported_field")

    def test_limit_is_a_bounded_decimal(self) -> None:
        self.assertEqual(parse(("entity", "findings"), ("field", "severity"), ("limit", "20")).limit, 20)
        self.assertEqual(parse(("entity", "findings"), ("field", "severity"), ("limit", "1")).limit, 1)
        for value in ("0", "21", "-1", "1e3", " 5", "+5", "٣", "", "99999999999999999999"):
            self.assertRefused([("entity", "findings"), ("field", "severity"), ("limit", value)], "invalid_limit")

    def test_prefix_is_normalized_stably_and_bounded(self) -> None:
        composed = parse(("entity", "findings"), ("field", "category"), ("prefix", "  Café  ")).prefix
        # Composed and trimmed only; case is folded by the database on both sides of the comparison.
        self.assertEqual(composed, "Café")
        self.assertEqual(parse(("entity", "findings"), ("field", "category"), ("prefix", "Café")).prefix, composed)
        self.assertEqual(parse(("entity", "findings"), ("field", "category"), ("prefix", "   ")).prefix, "")
        self.assertEqual(len(parse(("entity", "findings"), ("field", "category"),
                                   ("prefix", "a" * sqv.MAX_PREFIX)).prefix), sqv.MAX_PREFIX)
        self.assertRefused([("entity", "findings"), ("field", "category"), ("prefix", "a" * (sqv.MAX_PREFIX + 1))],
                           "invalid_prefix")
        for value in ("a\x00", "a\nb", "\x1b[0m", "a\x7f"):
            self.assertRefused([("entity", "findings"), ("field", "category"), ("prefix", value)], "invalid_prefix")

    def test_like_metacharacters_in_a_prefix_stay_literal_text(self) -> None:
        query = parse(("entity", "findings"), ("field", "category"), ("prefix", "50%_\\x"))
        self.assertEqual(query.prefix, "50%_\\x")
        statement = sqv.build_statements(query, scoped=True)
        self.assertNotIn("LIKE", statement.values_sql.upper())
        self.assertIn("starts_with", statement.values_sql)
        self.assertEqual(statement.params["prefix"], "50%_\\x")

    def test_filters_are_typed_and_exact(self) -> None:
        query = parse(("entity", "findings"), ("field", "category"), ("status", "active"), ("severity", "high"),
                      ("site_id", "site-a"))
        self.assertEqual(query.filters, (("severity", "high"), ("site_id", "site-a"), ("status", "active")))
        for name, value in (("status", "open"), ("severity", "HIGH"), ("status", ""), ("site_id", "a\x00"),
                            ("site_id", "x" * (sqv.MAX_FILTER_VALUE + 1))):
            self.assertRefused([("entity", "findings"), ("field", "category"), (name, value)], "invalid_filter")
        # Exact match: no trimming or case folding of filter values.
        self.assertEqual(parse(("entity", "findings"), ("field", "category"), ("rule_id", " R1")).filters,
                         (("rule_id", " R1"),))

    def test_filter_value_length_bounds_are_exact(self) -> None:
        exact = "x" * sqv.MAX_FILTER_VALUE
        self.assertEqual(parse(("entity", "findings"), ("field", "category"), ("rule_id", exact)).filters,
                         (("rule_id", exact),))
        self.assertEqual(parse(("entity", "findings"), ("field", "category"), ("rule_id", "x")).filters,
                         (("rule_id", "x"),))
        self.assertRefused([("entity", "findings"), ("field", "category"), ("rule_id", exact + "x")],
                           "invalid_filter")

    def test_control_characters_are_refused_in_prefixes_and_filters_across_c0_del_and_c1(self) -> None:
        for code in (0x00, 0x01, 0x09, 0x0A, 0x0D, 0x1F, 0x7F, 0x80, 0x85, 0x9F):
            char = chr(code)
            self.assertRefused([("entity", "findings"), ("field", "category"), ("prefix", f"a{char}")],
                               "invalid_prefix")
            self.assertRefused([("entity", "findings"), ("field", "category"), ("rule_id", f"r{char}")],
                               "invalid_filter")
        # A lone surrogate is refused too; printable neighbours of the control ranges are accepted.
        self.assertRefused([("entity", "findings"), ("field", "category"), ("prefix", "a\ud800")], "invalid_prefix")
        for char in (" ", "~", " ", " "):
            self.assertEqual(parse(("entity", "findings"), ("field", "category"), ("rule_id", f"r{char}")).filters,
                             (("rule_id", f"r{char}"),))
            self.assertEqual(parse(("entity", "findings"), ("field", "category"), ("prefix", f"a{char}b")).prefix,
                             f"a{char}b")

    def test_the_completed_field_is_left_out_of_its_own_filter(self) -> None:
        query = parse(("entity", "findings"), ("field", "status"), ("status", "active"), ("severity", "low"))
        self.assertEqual(query.filters, (("severity", "low"),))

    def test_inventory_filters_use_inventory_fields_only(self) -> None:
        self.assertRefused([("entity", "inventory"), ("field", "os"), ("severity", "high")], "unsupported_parameter")
        query = parse(("entity", "inventory"), ("field", "os"), ("platform", "windows"))
        self.assertEqual(query.filters, (("platform", "windows"),))


class InventoryListFilterTests(unittest.TestCase):
    """The inventory list's typed filters: the value read's own inventory allowlist and bounds, so a value the
    read counts can be listed with exactly the same condition."""

    def assertRefused(self, pairs: list[tuple[str, str]], code: str) -> OperatorAccessError:
        with self.assertRaises(OperatorAccessError) as caught:
            sqv.parse_inventory_list_filters(pairs)
        self.assertEqual((caught.exception.status, caught.exception.code), (400, code))
        return caught.exception

    def test_no_parameters_mean_no_filters(self) -> None:
        self.assertEqual(sqv.parse_inventory_list_filters([]), ())

    def test_each_inventory_field_of_the_value_read_is_an_exact_filter_in_name_order(self) -> None:
        pairs = [("platform", "linux"), ("site_id", "site-a"), ("os", "Windows 11"), ("delivery_state", "live"),
                 ("observation_source", "local-inventory")]
        self.assertEqual(sqv.parse_inventory_list_filters(pairs), tuple(sorted(pairs)))
        self.assertEqual({name for name, _ in pairs}, set(sqv.ENTITIES["inventory"].fields))
        # Exact: no trimming or case folding, and LIKE metacharacters are plain text.
        for value in (" Windows", "WINDOWS", "50%_\\x"):
            self.assertEqual(sqv.parse_inventory_list_filters([("os", value)]), (("os", value),))

    def test_value_read_controls_findings_fields_and_caller_authorization_are_refused(self) -> None:
        details = set()
        for name in ("entity", "field", "prefix", "limit", "severity", "status", "authorized_sites", "sites",
                     "hostname", "asset_id", "OS", "os ", ""):
            details.add(self.assertRefused([(name, "x")], "unsupported_parameter").detail)
        # One fixed message that never echoes the caller's parameter.
        self.assertEqual(len(details), 1)
        self.assertNotIn("authorized", details.pop())

    def test_every_filter_may_appear_only_once(self) -> None:
        self.assertRefused([("os", "a"), ("os", "a")], "unsupported_parameter")
        self.assertRefused([("site_id", "site-a"), ("site_id", "site-b")], "unsupported_parameter")

    def test_values_have_the_value_read_filter_bounds_exactly(self) -> None:
        exact = "x" * sqv.MAX_FILTER_VALUE
        self.assertEqual(sqv.parse_inventory_list_filters([("os", exact)]), (("os", exact),))
        self.assertEqual(sqv.parse_inventory_list_filters([("os", "x")]), (("os", "x"),))
        details = set()
        for value in ("", exact + "x", "a\ud800"):
            details.add(self.assertRefused([("os", value)], "invalid_filter").detail)
        for code in (0x00, 0x01, 0x09, 0x0A, 0x0D, 0x1F, 0x7F, 0x80, 0x85, 0x9F):
            details.add(self.assertRefused([("platform", f"p{chr(code)}")], "invalid_filter").detail)
        self.assertEqual(len(details), 1)

    def test_the_list_and_the_value_read_accept_exactly_the_same_filter_values(self) -> None:
        samples = ("live", "cached-retry", "Windows 11", " x", "", "x" * sqv.MAX_FILTER_VALUE,
                   "x" * (sqv.MAX_FILTER_VALUE + 1), "a\x00", "a\x85", "a\ud800", "~")
        for name in sqv.ENTITIES["inventory"].fields:
            completed = next(field for field in sqv.ENTITIES["inventory"].fields if field != name)
            for value in samples:
                with self.subTest(name=name, value=value):
                    try:
                        listed = sqv.parse_inventory_list_filters([(name, value)])
                    except OperatorAccessError:
                        listed = None
                    try:
                        counted = sqv.parse_request([("entity", "inventory"), ("field", completed), (name, value)]).filters
                    except OperatorAccessError:
                        counted = None
                    self.assertEqual(listed, counted)


class StatementTests(unittest.TestCase):
    def test_caller_text_never_reaches_the_sql_text(self) -> None:
        hostile = "x'); DROP TABLE findings; --"
        query = parse(("entity", "findings"), ("field", "category"), ("prefix", hostile), ("rule_id", hostile),
                      ("site_id", hostile))
        statement = sqv.build_statements(query, scoped=True)
        for sql in (statement.values_sql, statement.total_sql):
            self.assertNotIn("DROP", sql)
            self.assertNotIn(hostile, sql)
        self.assertIn(hostile, statement.params.values())

    def test_scoped_statements_bind_the_authorized_sites_and_the_list_visibility_rule(self) -> None:
        query = parse(("entity", "findings"), ("field", "severity"))
        scoped = sqv.build_statements(query, scoped=True)
        unscoped = sqv.build_statements(query, scoped=False)
        for statement in (scoped, unscoped):
            self.assertIn(":lab_scope", statement.values_sql)
            self.assertIn(":lab_scope", statement.total_sql)
        self.assertIn("ANY(CAST(:authorized_sites AS text[]))", scoped.values_sql)
        self.assertIn("ANY(CAST(:authorized_sites AS text[]))", scoped.total_sql)
        self.assertNotIn("authorized_sites", unscoped.values_sql)

    def test_inventory_scope_requires_verified_site_authority_like_the_inventory_list(self) -> None:
        query = parse(("entity", "inventory"), ("field", "os"))
        scoped = sqv.build_statements(query, scoped=True)
        unscoped = sqv.build_statements(query, scoped=False)
        self.assertIn("bound-credential", scoped.values_sql)
        self.assertIn("bound-credential", scoped.total_sql)
        self.assertNotIn("bound-credential", unscoped.values_sql)

    def test_values_are_bounded_ordered_deterministically_and_fetch_one_extra_row(self) -> None:
        query = parse(("entity", "findings"), ("field", "rule_id"), ("limit", "7"))
        statement = sqv.build_statements(query, scoped=True)
        self.assertEqual(statement.params["row_limit"], 8)
        self.assertIn('ORDER BY count DESC, findings.rule_id COLLATE "C" ASC', statement.values_sql)
        self.assertIn(f"length(findings.rule_id) BETWEEN 1 AND {sqv.MAX_VALUE_LENGTH}", statement.values_sql)
        self.assertIn("findings.rule_id IS NOT NULL", statement.values_sql)

    def test_only_selectable_values_are_counted_as_options(self) -> None:
        query = parse(("entity", "inventory"), ("field", "os"))
        statement = sqv.build_statements(query, scoped=True)
        # Empty values and values with control characters are never offered; the total still counts every row.
        self.assertIn(f"length(cta.os) BETWEEN 1 AND {sqv.MAX_VALUE_LENGTH}", statement.values_sql)
        self.assertIn("cta.os !~ :unprintable", statement.values_sql)
        self.assertNotIn(":unprintable", statement.total_sql)
        # The bound pattern is fixed text, not caller text, and rejects exactly what the request check rejects.
        # PostgreSQL text cannot hold NUL or surrogates, so C0 (except NUL), DEL and C1 cover the stored values.
        pattern = re.compile(statement.params["unprintable"])
        for code in range(1, 0x2100):
            char = chr(code)
            if 0xD800 <= code <= 0xDFFF:
                continue
            self.assertEqual(bool(pattern.search(f"a{char}b")), not sqv._printable(char), hex(code))

    def test_the_prefix_condition_applies_only_to_the_values(self) -> None:
        query = parse(("entity", "findings"), ("field", "category"), ("prefix", "inv"))
        statement = sqv.build_statements(query, scoped=True)
        self.assertIn("starts_with(lower(findings.category), lower(:prefix))", statement.values_sql)
        self.assertNotIn(":prefix", statement.total_sql)


class ReplyTests(unittest.TestCase):
    def test_counted_rows_beyond_the_limit_mark_the_answer_truncated(self) -> None:
        query = parse(("entity", "findings"), ("field", "rule_id"), ("limit", "2"))
        reply = sqv.counted_reply(query, [("r1", 5), ("r2", 3), ("r3", 1)], matched_total=9)
        self.assertEqual(reply["values"], [{"value": "r1", "count": 5}, {"value": "r2", "count": 3}])
        self.assertTrue(reply["truncated"])
        self.assertTrue(reply["counted"])
        self.assertEqual(reply["matched_total"], 9)
        self.assertEqual(reply["filters"], {})

    def test_unselectable_rows_are_never_offered_or_used_to_mark_truncation(self) -> None:
        query = parse(("entity", "inventory"), ("field", "os"), ("limit", "2"))
        rows = [("", 9), ("a\nb", 8), ("\x1b[31m", 7), ("x" * (sqv.MAX_VALUE_LENGTH + 1), 6), (None, 5),
                ("linux", 4), ("\U0001F600" * sqv.MAX_VALUE_LENGTH, 3)]
        reply = sqv.counted_reply(query, rows, matched_total=42)
        self.assertEqual(reply["values"], [{"value": "linux", "count": 4},
                                           {"value": "\U0001F600" * sqv.MAX_VALUE_LENGTH, "count": 3}])
        self.assertFalse(reply["truncated"])
        self.assertEqual(reply["matched_total"], 42)

    def test_selectable_value_length_bounds_are_exact(self) -> None:
        for value in ("a", "x" * sqv.MAX_VALUE_LENGTH, "\U0001F600" * sqv.MAX_VALUE_LENGTH):
            self.assertTrue(sqv._selectable(value), len(value))
        for value in ("", "x" * (sqv.MAX_VALUE_LENGTH + 1), "\U0001F600" * (sqv.MAX_VALUE_LENGTH + 1), None, 7,
                      b"bytes"):
            self.assertFalse(sqv._selectable(value), repr(value)[:20])

    def test_every_control_character_makes_a_value_unselectable_and_nothing_else_does(self) -> None:
        refused = [chr(code) for code in (*range(0x01, 0x20), *range(0x7F, 0xA0))]
        for char in refused:
            for value in (char, f"a{char}", f"{char}a", f"a{char}b"):
                self.assertFalse(sqv._selectable(value), hex(ord(char)))
        # Neighbours of the control ranges and other separators or format characters stay selectable.
        for char in (" ", "~", " ", "­", " ", " ", "​", "﻿", "\U0010fffd"):
            self.assertTrue(sqv._selectable(f"a{char}b"), hex(ord(char)))

    def test_exactly_limit_selectable_rows_are_not_truncated_whatever_unselectable_rows_follow(self) -> None:
        query = parse(("entity", "findings"), ("field", "rule_id"), ("limit", str(sqv.MAX_VALUES)))
        selectable = [(f"rule-{index:02d}", 100 - index) for index in range(sqv.MAX_VALUES)]
        unselectable = [("", 1), ("a\x85b", 1), ("a\x9f", 1), ("\x7f", 1), ("\t", 1),
                        ("x" * (sqv.MAX_VALUE_LENGTH + 1), 1)]
        reply = sqv.counted_reply(query, selectable + unselectable, matched_total=500)
        self.assertEqual([item["value"] for item in reply["values"]], [value for value, _ in selectable])
        self.assertFalse(reply["truncated"])
        # One more selectable row, even after the unselectable ones, marks the answer truncated.
        reply = sqv.counted_reply(query, selectable + unselectable + [("rule-zz", 1)], matched_total=500)
        self.assertEqual(len(reply["values"]), sqv.MAX_VALUES)
        self.assertTrue(reply["truncated"])

    def test_an_uncounted_answer_lists_only_static_enum_vocabulary(self) -> None:
        query = parse(("entity", "findings"), ("field", "severity"), ("prefix", "H"), ("status", "active"))
        reply = sqv.uncounted_reply(query)
        self.assertEqual(reply["values"], [{"value": "high", "count": None}])
        self.assertEqual((reply["counted"], reply["matched_total"]), (False, None))
        self.assertEqual(reply["filters"], {"status": "active"})
        free_text = parse(("entity", "findings"), ("field", "rule_id"))
        self.assertEqual(sqv.uncounted_reply(free_text)["values"], [])

    def test_an_uncounted_enum_answer_respects_the_limit(self) -> None:
        query = parse(("entity", "findings"), ("field", "severity"), ("limit", "2"))
        reply = sqv.uncounted_reply(query)
        self.assertEqual(len(reply["values"]), 2)
        self.assertTrue(reply["truncated"])


class SlotTests(unittest.TestCase):
    def test_a_busy_session_or_process_is_refused_instead_of_queued(self) -> None:
        slots = sqv.Slots(per_key=1, total=2)
        with slots.slot("a"):
            with self.assertRaises(OperatorAccessError) as caught:
                with slots.slot("a"):
                    pass
            self.assertEqual((caught.exception.status, caught.exception.code, caught.exception.retry_after),
                             (429, "query_values_busy", 1))
            with slots.slot("b"):
                with self.assertRaises(OperatorAccessError):
                    with slots.slot("c"):
                        pass
        with slots.slot("a"):
            pass
        self.assertEqual(slots.in_use(), 0)

    def test_slots_are_released_when_the_work_fails(self) -> None:
        slots = sqv.Slots(per_key=1, total=1)
        with self.assertRaises(RuntimeError):
            with slots.slot("a"):
                raise RuntimeError("boom")
        self.assertEqual(slots.in_use(), 0)

    def test_concurrent_slots_never_exceed_the_total(self) -> None:
        slots = sqv.Slots(per_key=8, total=3)
        release = threading.Event()
        settled = threading.Semaphore(0)
        lock = threading.Lock()
        acquired: list[int] = []
        refused: list[int] = []

        def worker(index: int) -> None:
            try:
                with slots.slot(str(index % 2)):
                    with lock:
                        acquired.append(slots.in_use())
                    settled.release()
                    release.wait(5)
            except OperatorAccessError:
                with lock:
                    refused.append(index)
                settled.release()

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for thread in threads:
            thread.start()
        for _ in threads:
            self.assertTrue(settled.acquire(timeout=5))
        release.set()
        for thread in threads:
            thread.join(5)
        self.assertEqual((len(acquired), len(refused)), (3, 5))
        self.assertLessEqual(max(acquired), 3)
        self.assertEqual(slots.in_use(), 0)


class BoundaryTests(unittest.TestCase):
    def test_the_module_keeps_no_answer_between_requests(self) -> None:
        """No cache that could survive a grant revocation: module state is immutable vocabulary only."""

        import types

        immutable = (str, int, float, bool, tuple, frozenset, types.MappingProxyType, type(None))
        for name, value in vars(sqv).items():
            if name.startswith("__") or callable(value) or isinstance(value, types.ModuleType):
                continue
            if type(value).__module__ in ("__future__", "typing"):
                continue
            if name in ("router", "SLOTS"):
                continue
            self.assertIsInstance(value, immutable, name)
        self.assertIsInstance(sqv.SLOTS, sqv.Slots)

    def test_the_router_exposes_only_one_read_route(self) -> None:
        routes = [(sorted(route.methods), route.path) for route in sqv.router.routes]
        self.assertEqual(routes, [(["GET"], "/api/v1/scoped-query-values")])


if __name__ == "__main__":
    unittest.main()
