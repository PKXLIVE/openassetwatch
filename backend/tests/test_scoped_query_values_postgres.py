"""Gated PostgreSQL tests for scoped query value completion.

Runs with ``OPENASSETWATCH_OPERATOR_ACCESS_POSTGRES_TEST=1`` on the operator
access harness: each test creates and drops its own randomly named database
and calls the real application over HTTP with real operator sessions.

Every request goes to the route exactly as the application mounts it; the
tests add or change no route.
"""

from __future__ import annotations

import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import patch
from urllib.parse import urlencode
from uuid import uuid4

from sqlalchemy import text

from tests import test_operator_access_postgres as operators

PATH = "/scoped-query-values"


def _mounted_route() -> Any:
    """The application's own route for the value read; it must be mounted once, flat, and never added by a test."""

    from fastapi.routing import APIRoute

    from app.main import app
    from app.scoped_query_values import scoped_query_values

    mounted = [route for route in app.routes if getattr(route, "path", None) == "/api/v1" + PATH]
    if len(mounted) != 1 or not isinstance(mounted[0], APIRoute) or mounted[0].endpoint is not scoped_query_values:
        raise AssertionError("the application does not mount the scoped value route exactly once")
    return mounted[0]


@unittest.skipUnless(operators.ENABLED, "requires isolated disposable operator PostgreSQL")
class ScopedQueryValuesPostgres(unittest.TestCase):
    def setUp(self) -> None:
        self.pg = operators.OperatorAccessPostgresTests()
        self.addCleanup(self.pg.doCleanups)
        self.pg.setUp()
        self.addCleanup(self.pg.tearDown)
        self.route = _mounted_route()
        self.admin = self.pg.admin()
        self._seeded_runs: set[str] = set()

    # ----- helpers -----------------------------------------------------------

    def seed(self, site: str, rows: list[dict[str, Any]]) -> None:
        now = datetime.now(timezone.utc)
        run = f"run-{site}"
        with self.pg.database_engine.begin() as connection:
            if run not in self._seeded_runs:
                connection.execute(text(
                    "INSERT INTO finding_evaluation_runs (run_id, trigger_type, scope_site_id, ruleset_version, "
                    "status, started_at, completed_at) VALUES (:run, 'manual', :site, 'test', 'completed', :now, :now)"),
                    {"run": run, "site": site, "now": now})
                self._seeded_runs.add(run)
            for row in rows:
                key = uuid4().hex
                connection.execute(text(
                    "INSERT INTO findings (finding_id, dedupe_key, rule_id, rule_version, engine_version, category, "
                    "subject_type, site_id, title, description, recommendation, severity, confidence, status, "
                    "evidence_freshness, first_seen_at, last_seen_at, evaluated_at, last_evaluation_run_id) VALUES "
                    "(:id, :dedupe, :rule, 1, 'test', :category, 'site', :site, 'T', 'D', 'R', :severity, 1.0, :status, "
                    "'fresh', :now, :now, :now, :run)"),
                    {"id": "fnd_" + key, "dedupe": "d" * 36 + key, "rule": row.get("rule_id", "rule-a"), "category": row.get("category", "inventory"),
                     "site": site, "severity": row.get("severity", "low"), "status": row.get("status", "active"),
                     "now": now, "run": run})

    def values(self, principal: Any, **params: str) -> Any:
        return principal.call("GET", PATH + "?" + urlencode(params))

    def ok(self, principal: Any, **params: str) -> dict[str, Any]:
        reply = self.values(principal, **params)
        self.assertEqual(reply.status, 200, reply.body)
        self.assertEqual(reply.header("Cache-Control"), "no-store")
        return reply.body

    def counts(self, principal: Any, **params: str) -> dict[str, int]:
        body = self.ok(principal, **params)
        self.assertTrue(body["counted"])
        return {item["value"]: item["count"] for item in body["values"]}

    def standard_findings(self) -> None:
        self.seed("site-a", [dict(severity="high", category="inventory"), dict(severity="high", category="inventory"),
                             dict(severity="medium", category="exposure"),
                             dict(severity="low", category="exposure", status="resolved")])
        self.seed("site-b", [dict(severity="high"), dict(severity="high"), dict(severity="high"),
                             dict(severity="critical")])

    # ----- the application's own mount -----------------------------------------

    def test_the_mounted_route_serves_both_entities_through_the_real_gate_and_nothing_else(self) -> None:
        from app.main import app

        routes = len(app.routes)
        self.standard_findings()
        _, viewer = self.pg.ready_operator(self.admin, "aliceview", site="site-a")
        for entity, field in (("findings", "severity"), ("inventory", "os")):
            with self.subTest(entity=entity):
                anonymous = self.values(self.pg.browser(), entity=entity, field=field)
                self.assertEqual((anonymous.status, anonymous.code), (401, "authentication_required"))
                self.assertEqual(anonymous.header("Cache-Control"), "no-store")
                body = self.ok(viewer, entity=entity, field=field)
                self.assertEqual((body["entity"], body["field"], body["counted"]), (entity, field, True))
                # Only GET is mounted; any other method is refused by routing before the endpoint runs.
                posted = viewer.call("POST", PATH + "?" + urlencode(dict(entity=entity, field=field)))
                self.assertEqual(posted.status, 405)
        self.assertEqual(self.counts(viewer, entity="findings", field="severity"), {"high": 2, "medium": 1, "low": 1})
        self.assertEqual(len(app.routes), routes)
        self.assertIs(_mounted_route(), self.route)

    # ----- authorization and revocation ----------------------------------------

    def test_counts_follow_current_grants_and_revocation_applies_to_the_next_identical_request(self) -> None:
        self.standard_findings()
        viewer_summary, viewer = self.pg.ready_operator(self.admin, "aliceview", site="site-a")
        _, foreign = self.pg.ready_operator(self.admin, "bobforeign", site="site-b")
        request = dict(entity="findings", field="severity")

        unauthenticated = self.values(self.pg.browser(), **request)
        self.assertEqual((unauthenticated.status, unauthenticated.code), (401, "authentication_required"))
        self.assertEqual(unauthenticated.header("Cache-Control"), "no-store")

        self.assertEqual(self.counts(viewer, **request), {"high": 2, "medium": 1, "low": 1})
        self.assertEqual(self.ok(viewer, **request)["matched_total"], 4)
        self.assertEqual(self.counts(foreign, **request), {"high": 3, "critical": 1})
        self.assertEqual(self.counts(self.admin, **request), {"high": 5, "critical": 1, "medium": 1, "low": 1})
        # Deterministic order: count descending, then value.
        self.assertEqual([v["value"] for v in self.ok(viewer, **request)["values"]], ["high", "low", "medium"])

        # A foreign site answers exactly like an unknown one: no rows, no count.
        foreign_site = self.ok(viewer, **request, site_id="site-b")
        unknown_site = self.ok(viewer, **request, site_id="site-zz")
        self.assertEqual((foreign_site["values"], foreign_site["matched_total"]), ([], 0))
        self.assertEqual({k: v for k, v in foreign_site.items() if k != "filters"},
                         {k: v for k, v in unknown_site.items() if k != "filters"})

        operator_id = viewer_summary["operator_id"]
        self.pg.grant(self.admin, operator_id, "site-b", "viewer")
        self.assertEqual(self.counts(viewer, **request), {"high": 5, "critical": 1, "medium": 1, "low": 1})
        self.pg.revoke(self.admin, operator_id, "site-b")
        self.assertEqual(self.counts(viewer, **request), {"high": 2, "medium": 1, "low": 1})
        self.pg.revoke(self.admin, operator_id, "site-a")
        emptied = self.ok(viewer, **request)
        self.assertEqual((emptied["values"], emptied["matched_total"]), ([], 0))

        # Ending the session ends value completion on the next request.
        foreign.call("POST", "/auth/logout")
        ended = self.values(foreign, **request)
        self.assertEqual(ended.status, 401)

    def test_the_counting_snapshot_re_proves_the_grants_and_narrows_a_stale_gate(self) -> None:
        from contextlib import contextmanager

        from app import scoped_query_values as sqv

        self.standard_findings()
        _, viewer = self.pg.ready_operator(self.admin, "aliceview", site="site-a")
        real_gate = sqv.operator_read_sites

        @contextmanager
        def stale_superset(request: Any, permission: str):
            with real_gate(request, permission):
                # A gate result that still lists a site the operator does not hold.
                yield ("site-a", "site-b")

        with patch.object(sqv, "operator_read_sites", stale_superset):
            self.assertEqual(self.counts(viewer, entity="findings", field="severity"),
                             {"high": 2, "medium": 1, "low": 1})

        @contextmanager
        def revoked_after_gate(request: Any, permission: str):
            with real_gate(request, permission) as sites:
                with self.pg.database_engine.begin() as connection:
                    connection.execute(text("UPDATE operator_sessions SET revoked_at = clock_timestamp(), "
                                            "revocation_reason = 'revoked' WHERE revoked_at IS NULL "
                                            "AND operator_id <> :admin"), {"admin": self.pg.admin_id})
                yield sites

        with patch.object(sqv, "operator_read_sites", revoked_after_gate):
            refused = self.values(viewer, entity="findings", field="severity")
        self.assertEqual((refused.status, refused.code), (401, "session_expired"))
        self.assertEqual(refused.header("Cache-Control"), "no-store")

    # ----- count consistency ---------------------------------------------------

    def test_counts_match_the_protected_lists(self) -> None:
        self.standard_findings()
        self.seed("site-a", [dict(severity="high", status="acknowledged", rule_id="rule-b")])
        _, viewer = self.pg.ready_operator(self.admin, "aliceview", site="site-a")
        for principal in (viewer, self.admin):
            for field, other in (("severity", "status"), ("status", "severity"), ("rule_id", "category")):
                body = self.ok(principal, entity="findings", field=field)
                listed_total = self.pg.body(principal, "/findings?limit=1")["total"]
                self.assertEqual(body["matched_total"], listed_total)
                self.assertEqual(sum(item["count"] for item in body["values"]), listed_total)
                for item in body["values"]:
                    listed = self.pg.body(principal, f"/findings?limit=1&{urlencode({field: item['value']})}")
                    self.assertEqual(item["count"], listed["total"], (field, item))
                # The completed field's own condition is left out; the others apply.
                filtered = self.ok(principal, entity="findings", field=field, **{field: body["values"][0]["value"]})
                self.assertEqual(filtered["filters"], {})
        narrowed = self.counts(viewer, entity="findings", field="severity", status="active")
        self.assertEqual(narrowed, {"high": 2, "medium": 1})
        self.assertEqual(self.ok(viewer, entity="findings", field="severity", status="active")["matched_total"],
                         self.pg.body(viewer, "/findings?limit=1&status=active")["total"])
        # Null values are not suggested but stay in the matched total.
        assets = self.ok(viewer, entity="findings", field="asset_id")
        self.assertEqual((assets["values"], assets["matched_total"]), ([], 5))

    def test_inventory_counts_match_the_protected_inventory_list(self) -> None:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        self.pg.reviewed_git_site(now - timedelta(minutes=3), {"host-win-a": (self.pg.GIT_PUBLISHER, "2.49.0")})
        with self.pg.database_engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO control_tower_assets (asset_key, asset_id, site_id, os, platform, first_seen_at, "
                "last_seen_at) VALUES ('unverified-key', 'unverified-asset', 'site-a', 'Unverified OS', 'other', "
                ":now, :now), ('foreign-key', 'foreign-asset', 'site-b', 'Foreign OS', 'other', :now, :now)"),
                {"now": now})
        _, viewer = self.pg.ready_operator(self.admin, "aliceview", site="site-a")
        for principal in (viewer, self.admin):
            listed = self.pg.body(principal, "/control-tower/assets")["assets"]
            for field in ("os", "platform", "site_id", "delivery_state"):
                body = self.ok(principal, entity="inventory", field=field)
                self.assertEqual(body["matched_total"], len(listed))
                expected: dict[str, int] = {}
                for asset in listed:
                    if asset[field] is not None:
                        expected[asset[field]] = expected.get(asset[field], 0) + 1
                self.assertEqual({v["value"]: v["count"] for v in body["values"]}, expected, (field, principal))
        viewer_os = self.counts(viewer, entity="inventory", field="os")
        self.assertNotIn("Unverified OS", viewer_os)
        self.assertNotIn("Foreign OS", viewer_os)
        self.assertIn("Foreign OS", self.counts(self.admin, entity="inventory", field="os"))

    # ----- refusals, escaping and bounds ---------------------------------------

    def test_unapproved_requests_are_refused_and_bounds_hold(self) -> None:
        self.seed("site-a", [dict(category="50%_off"), dict(category="50xyoff"), dict(category="50%Xoff"),
                             dict(category="_under"), dict(rule_id="r" * 300)]
                  + [dict(rule_id=f"rule-{index:02d}") for index in range(25)])
        _, viewer = self.pg.ready_operator(self.admin, "aliceview", site="site-a")
        for params, code in (
            (dict(entity="operators", field="username"), "unsupported_entity"),
            (dict(entity="findings", field="title"), "unsupported_field"),
            (dict(entity="findings", field="suppression_reason"), "unsupported_field"),
            (dict(entity="findings", field="severity", authorized_sites="site-b"), "unsupported_parameter"),
            (dict(entity="findings", field="severity", limit="21"), "invalid_limit"),
            (dict(entity="findings", field="severity", status="open"), "invalid_filter"),
            (dict(entity="findings", field="category", prefix="a" * 101), "invalid_prefix"),
        ):
            reply = self.values(viewer, **params)
            self.assertEqual((reply.status, reply.code), (400, code), params)
            self.assertEqual(reply.header("Cache-Control"), "no-store")

        token_only = self.pg.browser()
        reply = token_only.call("GET", PATH + "?entity=findings&field=severity",
                                headers={"X-OpenAssetWatch-Admin-Token": "anything"})
        self.assertEqual(reply.status, 401)
        reply = viewer.call("GET", PATH + "?entity=findings&field=severity",
                            headers={"X-OpenAssetWatch-Admin-Token": "anything"})
        self.assertEqual((reply.status, reply.code), (400, "ambiguous_principal"))

        # LIKE metacharacters are literal text.
        self.assertEqual(self.counts(viewer, entity="findings", field="category", prefix="50%_"), {"50%_off": 1})
        self.assertEqual(self.counts(viewer, entity="findings", field="category", prefix="_"), {"_under": 1})
        self.assertEqual(self.counts(viewer, entity="findings", field="category", prefix="%"), {})
        # Case folding is done by the database on both sides, for non-ASCII text too.
        self.seed("site-a", [dict(category="Écran")])
        for prefix in ("é", "É", "écr", "É"):
            self.assertEqual(self.counts(viewer, entity="findings", field="category", prefix=prefix), {"Écran": 1}, prefix)
        # The prefix is compared case-insensitively; values are returned exactly as stored.
        self.assertEqual(self.counts(viewer, entity="findings", field="category", prefix="50%X"), {"50%Xoff": 1})

        bounded = self.ok(viewer, entity="findings", field="rule_id", limit="20")
        self.assertEqual(len(bounded["values"]), 20)
        self.assertTrue(bounded["truncated"])
        self.assertNotIn("r" * 300, [v["value"] for v in bounded["values"]])
        everything = self.ok(viewer, entity="findings", field="rule_id", prefix="rr")
        self.assertEqual(everything["values"], [])
        self.assertEqual(everything["matched_total"], 31)

        # A session that must still change its password is refused by the gate.
        self.pg.create(self.admin, "carolnew")
        fresh = self.pg.browser()
        self.assertEqual(fresh.login("carolnew", operators.TEMPORARY).status, 200)
        reply = self.values(fresh, entity="findings", field="severity")
        self.assertEqual((reply.status, reply.code), (403, "password_change_required"))

        # An operator with no grant sees nothing at all.
        _, ungranted = self.pg.ready_operator(self.admin, "danungranted")
        empty = self.ok(ungranted, entity="findings", field="severity")
        self.assertEqual((empty["values"], empty["matched_total"]), ([], 0))

    def test_stored_values_are_offered_only_within_exact_length_and_control_character_bounds(self) -> None:
        from app import scoped_query_values as sqv

        longest = "x" * sqv.MAX_VALUE_LENGTH
        selectable = [longest, "a b"] + [f"rule-{index:02d}" for index in range(sqv.MAX_VALUES - 2)]
        # Each unselectable value is stored more often than any selectable one, so it would sort first if offered.
        unselectable = ["x" * (sqv.MAX_VALUE_LENGTH + 1), "", "a\tb", "a\x01b", "a\x1fb", "a\x7fb", "a\x80b",
                        "a\x85b", "a\x9fb"]
        # The protected-list cross-check reads one row, ordered by severity first: a high-severity row whose
        # rule_id satisfies the findings response contract makes that row deterministic.
        self.seed("site-a", [dict(category="bounds", rule_id=value, severity="high" if value == "rule-00" else "low")
                             for value in selectable]
                  + [dict(category="bounds", rule_id=value) for value in unselectable for _ in range(3)]
                  + [dict(category="other", rule_id="rule-other")])
        _, viewer = self.pg.ready_operator(self.admin, "aliceview", site="site-a")
        matched = len(selectable) + 3 * len(unselectable)

        for principal in (viewer, self.admin):
            exact = self.ok(principal, entity="findings", field="rule_id", category="bounds",
                            limit=str(sqv.MAX_VALUES))
            self.assertEqual({item["value"]: item["count"] for item in exact["values"]},
                             dict.fromkeys(selectable, 1))
            self.assertFalse(exact["truncated"])
            self.assertEqual(exact["matched_total"], matched)
            self.assertEqual(exact["matched_total"],
                             self.pg.body(principal, "/findings?limit=1&category=bounds")["total"])

            one_less = self.ok(principal, entity="findings", field="rule_id", category="bounds",
                               limit=str(sqv.MAX_VALUES - 1))
            self.assertEqual(len(one_less["values"]), sqv.MAX_VALUES - 1)
            self.assertTrue(one_less["truncated"])
            self.assertTrue(set(item["value"] for item in one_less["values"]) <= set(selectable))

            # The prefix narrows to selectable values only; control-bearing values sharing the prefix stay hidden.
            self.assertEqual(self.counts(principal, entity="findings", field="rule_id", category="bounds",
                                         prefix="a"), {"a b": 1})
            self.assertEqual(self.counts(principal, entity="findings", field="rule_id", category="bounds",
                                         prefix="x" * sqv.MAX_PREFIX), {longest: 1})

        # One more selectable value makes the exact-limit answer truncated.
        self.seed("site-a", [dict(category="bounds", rule_id="rule-zz")])
        over = self.ok(viewer, entity="findings", field="rule_id", category="bounds", limit=str(sqv.MAX_VALUES))
        self.assertEqual(len(over["values"]), sqv.MAX_VALUES)
        self.assertTrue(over["truncated"])
        self.assertEqual(over["matched_total"], matched + 1)

    def test_budget_and_concurrency_bounds(self) -> None:
        from app import scoped_query_values as sqv

        self.standard_findings()
        _, viewer = self.pg.ready_operator(self.admin, "aliceview", site="site-a")
        original = sqv.build_statements

        def slow(query: Any, *, scoped: bool) -> Any:
            statements = original(query, scoped=scoped)
            return replace(statements, total_sql=statements.total_sql.replace(
                "SELECT COUNT(*)", "SELECT COUNT(*) + 0 * length(pg_sleep(3)::text)", 1))

        with patch.object(sqv, "build_statements", slow):
            enum = self.ok(viewer, entity="findings", field="severity", prefix="h")
            free = self.ok(viewer, entity="findings", field="rule_id")
        self.assertEqual((enum["counted"], enum["values"], enum["matched_total"]),
                         (False, [{"value": "high", "count": None}], None))
        self.assertEqual((free["counted"], free["values"]), (False, []))

        with patch.object(sqv, "SLOTS", sqv.Slots(per_key=0, total=0)):
            busy = self.values(viewer, entity="findings", field="severity")
        self.assertEqual((busy.status, busy.code, busy.header("Retry-After")), (429, "query_values_busy", "1"))
        self.assertEqual(sqv.SLOTS.in_use(), 0)

    # ----- the inventory list's own typed filters --------------------------------

    INVENTORY_FIELDS = ("delivery_state", "observation_source", "os", "platform", "site_id")

    def inventory_fixture(self) -> None:
        """Verified site-a assets bound to the reviewed source, plus an unverified site-a and a foreign site-b asset.

        Values cover case-only differences, LIKE metacharacters, nulls and both delivery states."""

        now = datetime.now(timezone.utc).replace(microsecond=0)
        self.pg.reviewed_git_site(now - timedelta(minutes=3), {"host-win-a": (self.pg.GIT_PUBLISHER, "2.49.0")})
        verified = [("v1", "Windows 11", "windows/amd64", "local-inventory", "live"),
                    ("v2", "windows 11", "windows/amd64", "endpoint-agent", "cached-retry"),
                    ("v3", None, None, None, "live"),
                    ("v4", "50%_off", "linux", "local-inventory", "live"),
                    ("v5", "50xyoff", "linux", "local-inventory", "cached-retry")]
        others = [("unverified", "site-a", "Windows 11", "linux", "local-inventory", "live"),
                  ("foreign", "site-b", "Windows 11", "foreign-platform", "foreign-source", "live")]
        with self.pg.database_engine.begin() as connection:
            insert = text(
                "INSERT INTO control_tower_assets (asset_key, asset_id, site_id, os, platform, observation_source, "
                "delivery_state, first_seen_at, last_seen_at) VALUES (:key, :asset, :site, :os, :platform, :source, "
                ":state, :now, :now)")
            for asset, os_name, platform, source, state in verified:
                connection.execute(insert, {"key": f"{asset}-key", "asset": asset, "site": "site-a", "os": os_name,
                                            "platform": platform, "source": source, "state": state, "now": now})
                # The same bound-credential authority the ingested site-a asset holds.
                connection.execute(text(
                    "INSERT INTO canonical_asset_authority (asset_key, site_id, asset_id, canonical_collection_id, "
                    "source_id, adapter_type, source_authority, trust_rank, compatibility_status, observed_at) "
                    "SELECT :key, site_id, :asset, canonical_collection_id, source_id, adapter_type, source_authority, "
                    "trust_rank, compatibility_status, observed_at FROM canonical_asset_authority "
                    "WHERE site_id = 'site-a' AND asset_id = 'host-win-a'"), {"key": f"{asset}-key", "asset": asset})
            for asset, site, os_name, platform, source, state in others:
                connection.execute(insert, {"key": f"{asset}-key", "asset": asset, "site": site, "os": os_name,
                                            "platform": platform, "source": source, "state": state, "now": now})

    def listed(self, principal: Any, **filters: str) -> list[dict[str, Any]]:
        query = "?" + urlencode(filters) if filters else ""
        return self.pg.body(principal, "/control-tower/assets" + query)["assets"]

    def assertInventoryAgrees(self, principal: Any) -> int:
        """Every value count and total equals the length of the inventory list filtered the same way."""

        checks = 0
        everything = self.listed(principal)
        for field in self.INVENTORY_FIELDS:
            for other in (None, *[name for name in self.INVENTORY_FIELDS if name != field]):
                conditions = [{}] if other is None else [
                    {other: value} for value in sorted({a[other] for a in everything if a[other] is not None})]
                for condition in conditions:
                    with self.subTest(field=field, condition=condition):
                        body = self.ok(principal, entity="inventory", field=field, limit="20", **condition)
                        self.assertTrue(body["counted"])
                        self.assertFalse(body["truncated"])
                        base = self.listed(principal, **condition)
                        self.assertEqual(body["matched_total"], len(base))
                        # Nulls are never offered but stay in the total, exactly as the list keeps them.
                        self.assertEqual(sum(v["count"] for v in body["values"]),
                                         len([a for a in base if a[field] is not None]))
                        for item in body["values"]:
                            narrowed = self.listed(principal, **condition, **{field: item["value"]})
                            self.assertEqual(item["count"], len(narrowed), item)
                            self.assertTrue(all(a[field] == item["value"] for a in narrowed))
                            checks += 1
        return checks

    def test_inventory_list_filters_agree_with_the_value_read_for_every_reader(self) -> None:
        self.inventory_fixture()
        _, viewer = self.pg.ready_operator(self.admin, "aliceview", site="site-a")
        _, foreign = self.pg.ready_operator(self.admin, "bobforeign", site="site-b")

        # The site reader lists only verified site-a assets; the unverified and foreign ones never appear.
        self.assertEqual({a["asset_id"] for a in self.listed(viewer)}, {"host-win-a", "v1", "v2", "v3", "v4", "v5"})
        self.assertEqual(self.listed(foreign), [])
        self.assertEqual({a["asset_id"] for a in self.listed(self.admin)},
                         {"host-win-a", "v1", "v2", "v3", "v4", "v5", "unverified", "foreign"})
        for principal in (viewer, foreign, self.admin):
            self.assertInventoryAgrees(principal)
        self.assertGreater(self.assertInventoryAgrees(viewer), 20)

        # Exact equality: case is significant and LIKE metacharacters are plain text.
        self.assertEqual([a["asset_id"] for a in self.listed(viewer, os="Windows 11")], ["v1"])
        self.assertEqual([a["asset_id"] for a in self.listed(viewer, os="windows 11")], ["v2"])
        self.assertEqual([a["asset_id"] for a in self.listed(viewer, os="50%_off")], ["v4"])
        self.assertEqual(self.listed(viewer, os="Windows"), [])
        self.assertEqual(self.listed(viewer, os="%"), [])
        self.assertEqual({a["asset_id"] for a in self.listed(self.admin, os="Windows 11")}, {"v1", "unverified", "foreign"})
        self.assertEqual({a["asset_id"] for a in self.listed(viewer, delivery_state="cached-retry", platform="linux")},
                         {"v5"})

        # A site filter narrows inside the reader's sites and never widens them: foreign and unknown sites are empty.
        for site in ("site-b", "site-zz"):
            self.assertEqual(self.listed(viewer, site_id=site), [])
            self.assertEqual(self.ok(viewer, entity="inventory", field="os", site_id=site)["matched_total"], 0)
        self.assertEqual({a["asset_id"] for a in self.listed(self.admin, site_id="site-b")}, {"foreign"})
        self.assertEqual(self.listed(self.admin, site_id="site-b", os="Windows 11")[0]["platform"], "foreign-platform")

    def test_inventory_list_filters_replay_identically_and_follow_current_grants(self) -> None:
        self.inventory_fixture()
        viewer_summary, viewer = self.pg.ready_operator(self.admin, "aliceview", site="site-a")
        filters = {"platform": "windows/amd64", "site_id": "site-a"}
        first = self.listed(viewer, **filters)
        self.assertEqual({a["asset_id"] for a in first}, {"v1", "v2"})
        self.assertEqual(self.listed(viewer, **filters), first)
        self.assertEqual(self.ok(viewer, entity="inventory", field="os", **filters)["matched_total"], len(first))

        operator_id = viewer_summary["operator_id"]
        self.pg.revoke(self.admin, operator_id, "site-a")
        self.assertEqual(self.listed(viewer, **filters), [])
        self.assertEqual(self.ok(viewer, entity="inventory", field="os", **filters)["matched_total"], 0)
        # A new grant on the foreign site shows only that site's verified assets (none), never the old site's.
        self.pg.grant(self.admin, operator_id, "site-b", "viewer")
        self.assertEqual(self.listed(viewer, **filters), [])
        self.assertEqual(self.listed(viewer), [])
        self.pg.grant(self.admin, operator_id, "site-a", "viewer")
        self.assertEqual(self.listed(viewer, **filters), first)

    def test_inventory_list_refuses_unapproved_filters_and_anonymous_callers_with_no_store(self) -> None:
        self.inventory_fixture()
        _, viewer = self.pg.ready_operator(self.admin, "aliceview", site="site-a")
        for query, status, code in (("authorized_sites=site-b", 400, "unsupported_parameter"),
                                    ("os=a&os=b", 400, "unsupported_parameter"),
                                    ("hostname=h", 400, "unsupported_parameter"),
                                    ("os=", 400, "invalid_filter"),
                                    ("platform=%C2%85", 400, "invalid_filter"),
                                    ("os=" + "x" * 161, 400, "invalid_filter")):
            with self.subTest(query=query):
                reply = viewer.call("GET", "/control-tower/assets?" + query)
                self.assertEqual((reply.status, reply.code), (status, code))
                self.assertEqual(reply.header("Cache-Control"), "no-store")
        anonymous = self.pg.browser().call("GET", "/control-tower/assets?os=Windows%2011&authorized_sites=site-b")
        self.assertEqual((anonymous.status, anonymous.code), (401, "authentication_required"))
        self.assertEqual(anonymous.header("Cache-Control"), "no-store")


if __name__ == "__main__":
    unittest.main()
