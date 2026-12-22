"""Web page monitoring from recorded captures (attack surface, web monitoring lane).

Pure tests of the rules: watch URL canonicalization, capture normalization,
content hashing, change derivation, muting, knowledge cutoffs, scope
withholding, verified scope expiry and approval continuity, observation replay
identity, and the history integrity check. Every fixture is synthetic. No
network, no database: the store's pure approval helpers are imported without
opening a connection.
"""

from __future__ import annotations

import ast
import pathlib
import unittest
from datetime import datetime, timedelta, timezone

import json

from app.web_monitoring import (
    DERIVATION_VERSION,
    DYNAMIC_AFTER,
    GENESIS_DIGEST,
    LIMITATION_CODES,
    MAX_CAPTURES_PER_WATCH,
    MAX_DIFF_ITEMS,
    MAX_SCRIPTS,
    MAX_VIEW_CAPTURES,
    MAX_VIEW_CHANGES,
    WebMonitoringValueError,
    capture_digest,
    check_history,
    derive_watch,
    event_digest,
    normalize_capture,
    normalize_watch_url,
    watch_state_digest,
)
from app.external_scope import RECORD_FIELDS, evaluate_guard
from app.web_monitoring_store import CAPABILITY, approval_start, disclosed

T = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
H = "a" * 64
H2 = "b" * 64
H3 = "c" * 64
WATCH = {"watch_id": "wmw_" + "1" * 32, "site_id": "site-a", "url": "https://www.example.com/login",
         "scheme": "https", "host": "www.example.com", "port": 443, "source": "fixture-import", "asset_id": None,
         "created_by": "opr_" + "0" * 32, "created_at": T - timedelta(days=1)}


def raw(**overrides):
    value = {"source": "fixture-import", "source_record_id": "rec-1", "captured_at": T, "status_code": 200,
             "content_type": "text/html; charset=utf-8", "final_url": None, "body_sha256": H, "body_bytes": 1200,
             "truncated": False, "scripts": [], "screenshot_sha256": None}
    value.update(overrides)
    return value


def capture(number: int, *, at: datetime | None = None, **overrides):
    """A stored capture: normalized fields plus store identity and integrity."""

    normalized = normalize_capture(WATCH, raw(source_record_id=f"rec-{number}",
                                              captured_at=at or T + timedelta(hours=number), **overrides))
    return {**normalized, "capture_id": "wmc_" + f"{number:032x}", "watch_id": WATCH["watch_id"],
            "site_id": "site-a", "recorded_at": (at or T + timedelta(hours=number)) + timedelta(minutes=1),
            "recorded_by": "opr_" + "0" * 32, "scope_id": "scp_" + "2" * 32, "scope_revision": 2,
            "integrity_state": "consistent"}


def derive(captures, withdrawals=(), *, as_of=None, consistent=True, scope_current=True, withheld=0):
    return derive_watch(list(captures), list(withdrawals), as_of=as_of or T + timedelta(days=30),
                        history_consistent=consistent, scope_current=scope_current, withheld=withheld)


class WatchUrlTests(unittest.TestCase):
    def test_canonical_form_lowercases_host_drops_default_port_fragment_and_adds_root_path(self):
        self.assertEqual(normalize_watch_url("HTTPS://WWW.Example.COM:443#top")["url"], "https://www.example.com/")
        result = normalize_watch_url("http://shop.example.com:8080/a/b%2F")
        self.assertEqual(result, {"url": "http://shop.example.com:8080/a/b%2F", "scheme": "http",
                                  "host": "shop.example.com", "port": 8080, "service_key": "tcp/8080"})
        self.assertEqual(normalize_watch_url("https://www.example.com/")["service_key"], "tcp/443")

    def test_percent_encoding_has_one_spelling(self):
        # Unreserved characters are decoded and other escapes are uppercased, so one page is one watch.
        self.assertEqual(normalize_watch_url("https://www.example.com/%7euser/a%2fb%41")["url"],
                         "https://www.example.com/~user/a%2FbA")
        self.assertEqual(normalize_watch_url("https://www.example.com/%7Euser/a%2Fb%61")["url"],
                         "https://www.example.com/~user/a%2Fba")
        for value in ("https://www.example.com/%2e%2E/login", "https://www.example.com/a/%2E"):
            with self.subTest(value=value), self.assertRaises(WebMonitoringValueError):
                normalize_watch_url(value)
        script = normalize_capture(WATCH, raw(scripts=[{"src": "https://cdn.vendor.example/%6Aquery.js"}]))["scripts"][0]
        self.assertEqual(script["src"], "https://cdn.vendor.example/jquery.js")

    def test_refuses_queries_credentials_addresses_other_schemes_and_malformed_values(self):
        for value in (
            "https://www.example.com/?token=secret", "https://www.example.com/?", "https://u:p@www.example.com/",
            "https://203.0.114.5/", "https://[2001:4860::1]/", "ftp://www.example.com/", "//www.example.com/",
            "https://*.example.com/", "https://www.example.com/a b", "https://www.example.com/\x00",
            "https://www.example.com:0/", "https://www.example.com:70000/", "https://localhost/",
            "https://www.example.com/%zz", "https://www.example.com/" + "a" * 2048, 42, None,
            "https://www.example.com/é", "https://www.example.com/a/../login", "https://www.example.com/./login",
            "https://www.example.com/a/..", "https://www.example.com/login;jsessionid=abc",
        ):
            with self.subTest(value=value), self.assertRaises(WebMonitoringValueError):
                normalize_watch_url(value)


class CaptureTests(unittest.TestCase):
    def test_html_capture_keeps_metadata_digests_and_sorted_unique_scripts_without_query_values(self):
        result = normalize_capture(WATCH, raw(scripts=[
            {"src": "https://cdn.vendor.example/lib.js?v=1&key=SECRET"},
            {"src": "https://www.example.com/app.js", "sha256": H2},
            {"inline_sha256": H3},
            {"src": "https://cdn.vendor.example/lib.js?v=2"},
        ], screenshot_sha256=H2))
        self.assertEqual(result["outcome"], "captured")
        self.assertEqual(result["kind"], "html")
        self.assertEqual(result["screenshot_sha256"], H2)
        self.assertNotIn("SECRET", repr(result))
        self.assertEqual(result["scripts"], [
            {"identity": "https://cdn.vendor.example/lib.js", "src": "https://cdn.vendor.example/lib.js",
             "host": "cdn.vendor.example", "inline": False, "sha256": None, "host_class": "unattributed",
             "query_removed": True},
            {"identity": "https://www.example.com/app.js", "src": "https://www.example.com/app.js",
             "host": "www.example.com", "inline": False, "sha256": H2, "host_class": "same-host",
             "query_removed": False},
            {"identity": "inline:" + H3, "src": None, "host": None, "inline": True, "sha256": H3,
             "host_class": None, "query_removed": False},
        ])
        self.assertRegex(result["content_hash"], r"^[0-9a-f]{64}$")
        self.assertRegex(result["request_sha256"], r"^[0-9a-f]{64}$")

    def test_reference_path_parameters_are_removed_and_reference_length_is_bounded(self):
        result = normalize_capture(WATCH, raw(scripts=[{"src": "https://cdn.vendor.example/a;jsessionid=SECRET/lib.js"}],
                                              final_url="https://www.example.com/login;sid=SECRET"))
        self.assertNotIn("SECRET", repr(result))
        self.assertEqual(result["scripts"][0]["src"], "https://cdn.vendor.example/a/lib.js")
        self.assertTrue(result["scripts"][0]["query_removed"])
        self.assertEqual(result["final_url"], "https://www.example.com/login")
        with self.assertRaises(WebMonitoringValueError):
            normalize_capture(WATCH, raw(scripts=[{"src": "https://cdn.vendor.example/" + "a" * 512}]))
        with self.assertRaises(WebMonitoringValueError):
            normalize_capture(WATCH, raw(scripts=[{"src": "https://cdn.vendor.example/a/../lib.js"}]))

    def test_script_hosts_on_the_same_registrable_domain_are_not_attributed(self):
        # No registrable-domain, shared edge, or origin inference: only the exact page host is same-host.
        result = normalize_capture(WATCH, raw(scripts=[{"src": "https://static.example.com/a.js"}]))
        self.assertEqual(result["scripts"][0]["host_class"], "unattributed")

    def test_content_hash_ignores_screenshot_and_script_order_but_not_body_status_or_script_digest(self):
        scripts = [{"src": "https://a.example.net/x.js"}, {"inline_sha256": H3}]
        base = normalize_capture(WATCH, raw(scripts=scripts))
        same = normalize_capture(WATCH, raw(scripts=list(reversed(scripts)), screenshot_sha256=H2,
                                            source_record_id="other"))
        self.assertEqual(base["content_hash"], same["content_hash"])
        self.assertNotEqual(base["request_sha256"], same["request_sha256"])
        # Each change differs from the base in exactly one field.
        for change in ({"body_sha256": H2}, {"status_code": 203},
                       {"scripts": [{"src": "https://a.example.net/x.js", "sha256": H}, {"inline_sha256": H3}]}):
            with self.subTest(change=change):
                changed = normalize_capture(WATCH, raw(**{"scripts": scripts, **change}))
                self.assertNotEqual(base["content_hash"], changed["content_hash"])

    def test_status_boundaries(self):
        outcomes = {1: "no-content", 199: "no-content", 200: "captured", 203: "captured", 204: "no-content",
                    205: "no-content", 299: "captured", 301: "no-content", 304: "no-content", 399: "no-content",
                    400: "fetch-failed", 0: "fetch-failed"}
        for status, outcome in outcomes.items():
            with self.subTest(status=status):
                result = normalize_capture(WATCH, raw(status_code=status, scripts=[{"inline_sha256": H3}],
                                                      screenshot_sha256=H2))
                self.assertEqual(result["outcome"], outcome)
                if outcome != "captured":
                    self.assertEqual((result["body_sha256"], result["scripts"], result["screenshot_sha256"],
                                      result["content_hash"]), (None, [], None, None))
        # A redirect off the subject is reported as such whatever its final status.
        self.assertEqual(normalize_capture(WATCH, raw(status_code=301, final_url="https://elsewhere.example/"))
                         ["outcome"], "redirected-off-subject")

    def test_one_script_loaded_twice_with_disagreeing_digests_has_an_unknown_digest(self):
        result = normalize_capture(WATCH, raw(scripts=[{"src": "https://a.example.net/x.js?v=1", "sha256": H},
                                                       {"src": "https://a.example.net/x.js?v=2", "sha256": H2}]))
        self.assertEqual(len(result["scripts"]), 1)
        self.assertIsNone(result["scripts"][0]["sha256"])
        agreeing = normalize_capture(WATCH, raw(scripts=[{"src": "https://a.example.net/x.js", "sha256": H},
                                                         {"src": "https://a.example.net/x.js?v=2", "sha256": H}]))
        self.assertEqual((agreeing["scripts"][0]["sha256"], agreeing["scripts"][0]["query_removed"]), (H, True))

    def test_failed_fetch_and_off_subject_redirect_keep_no_content(self):
        for status in (0, 404, 503):
            failed = normalize_capture(WATCH, raw(status_code=status, scripts=[{"inline_sha256": H3}]))
            self.assertEqual((failed["outcome"], failed["body_sha256"], failed["scripts"], failed["content_hash"]),
                             ("fetch-failed", None, [], None))
        moved = normalize_capture(WATCH, raw(final_url="https://login.other-idp.example/sso?state=abc",
                                             screenshot_sha256=H2))
        self.assertEqual(moved["outcome"], "redirected-off-subject")
        self.assertEqual(moved["final_url"], "https://login.other-idp.example/sso")
        self.assertIsNone(moved["body_sha256"])
        self.assertIsNone(moved["screenshot_sha256"])
        self.assertIsNone(moved["content_hash"])
        # A redirect on the same host is the page itself.
        same = normalize_capture(WATCH, raw(final_url="https://www.example.com/login/"))
        self.assertEqual(same["outcome"], "captured")
        # A scheme downgrade on the same host is off the watched subject.
        self.assertEqual(normalize_capture(WATCH, raw(final_url="http://www.example.com/login"))["outcome"],
                         "redirected-off-subject")

    def test_kind_from_content_type_then_path_and_scripts_only_for_html(self):
        script_watch = {**WATCH, "url": "https://www.example.com/app.js"}
        self.assertEqual(normalize_capture(script_watch, raw(content_type="application/javascript"))["kind"],
                         "script")
        self.assertEqual(normalize_capture(script_watch, raw(content_type=None))["kind"], "script")
        self.assertEqual(normalize_capture(WATCH, raw(content_type="application/json"))["kind"], "other")
        with self.assertRaises(WebMonitoringValueError):
            normalize_capture(script_watch, raw(content_type="application/javascript",
                                                scripts=[{"inline_sha256": H3}]))

    def test_refuses_malformed_capture_fields(self):
        cases = [
            {"source": "Bad Source"}, {"source": "other-import"}, {"source_record_id": ""},
            {"source_record_id": "a b"}, {"captured_at": T.replace(tzinfo=None)}, {"status_code": 600},
            {"status_code": True}, {"status_code": "200"}, {"body_sha256": None}, {"body_sha256": "A" * 64},
            {"body_bytes": -1}, {"body_bytes": 1.5}, {"truncated": "no"}, {"content_type": "text/html\n"},
            {"content_type": "x" * 201}, {"screenshot_sha256": "nothex"}, {"final_url": "javascript:alert(1)"},
            {"scripts": [{"src": "/relative.js"}]}, {"scripts": [{"src": "https://a.example.net/x.js",
                                                                  "inline_sha256": H}]},
            {"scripts": [{"inline_sha256": H, "extra": 1}]}, {"scripts": [{}]}, {"scripts": "none"},
            {"scripts": [{"src": "https://a.example.net/" + str(n) + ".js"} for n in range(MAX_SCRIPTS + 1)]},
            {"screenshot": "iVBORw0KGgo="}, {"body": "<html>"},
            # A trailing newline never passes a pattern.
            {"body_sha256": H + "\n"}, {"source_record_id": "rec-1\n"}, {"screenshot_sha256": H2 + "\n"},
            {"scripts": [{"inline_sha256": H + "\n"}]}, {"final_url": "https://www.example.com/\n"},
        ]
        for change in cases:
            with self.subTest(change=change), self.assertRaises(WebMonitoringValueError):
                normalize_capture(WATCH, raw(**change))

    def test_script_hosts_may_be_public_addresses_but_not_private_ones(self):
        result = normalize_capture(WATCH, raw(scripts=[{"src": "https://8.8.4.4/x.js"}]))
        self.assertEqual(result["scripts"][0]["host"], "8.8.4.4")
        with self.assertRaises(WebMonitoringValueError):
            normalize_capture(WATCH, raw(scripts=[{"src": "http://10.0.0.5/x.js"}]))


class DerivationTests(unittest.TestCase):
    def test_no_captures_is_reported_as_such_with_standing_limitations(self):
        result = derive([])
        self.assertEqual(result["derivation_version"], DERIVATION_VERSION)
        self.assertEqual(result["watch_state"], "no-captures")
        self.assertEqual(result["reason_codes"], ["WEB_NO_CAPTURES"])
        self.assertEqual(result["limitations"], list(LIMITATION_CODES))
        self.assertEqual((result["exposure_inference"], result["ownership_inference"], result["decision_input"]),
                         ("none", "none", "not-used"))

    def test_first_capture_is_the_baseline_then_identical_content_is_unchanged(self):
        first, second = capture(1), capture(2)
        result = derive([first])
        self.assertEqual((result["watch_state"], result["baseline_capture_id"], result["changes"]),
                         ("baseline", first["capture_id"], []))
        result = derive([first, second])
        self.assertEqual(result["watch_state"], "unchanged")
        self.assertEqual([item["comparison"] for item in result["captures"]], ["baseline", "unchanged"])
        self.assertEqual(result["changes"], [])

    def test_new_unattributed_script_host_is_a_high_change_and_dropping_it_is_reported(self):
        page = [capture(1), capture(2, scripts=[{"src": "https://cdn.vendor.example/lib.js"}]),
                capture(3, scripts=[{"src": "https://cdn.vendor.example/lib.js"},
                                    {"src": "https://cdn.vendor.example/more.js"}]),
                capture(4)]
        result = derive(page)
        severities = [(item["capture_id"], item["severity"]) for item in result["changes"]]
        self.assertEqual(severities, [(page[1]["capture_id"], "high"), (page[2]["capture_id"], "medium"),
                                      (page[3]["capture_id"], "info")])
        first = result["changes"][0]
        self.assertEqual(first["from_capture_id"], page[0]["capture_id"])
        self.assertEqual(first["diff"]["new_unattributed_hosts"], ["cdn.vendor.example"])
        self.assertEqual(first["diff"]["scripts_added"], ["https://cdn.vendor.example/lib.js"])
        self.assertEqual(result["changes"][2]["diff"]["gone_unattributed_hosts"], ["cdn.vendor.example"])
        self.assertEqual(result["unattributed_script_hosts"], [])
        self.assertEqual(result["watch_state"], "changed")

    def test_same_host_script_added_is_low_and_body_only_change_is_info(self):
        result = derive([capture(1), capture(2, body_sha256=H2),
                         capture(3, body_sha256=H2, scripts=[{"src": "https://www.example.com/app.js"}])])
        self.assertEqual([item["severity"] for item in result["changes"]], ["info", "low"])
        self.assertEqual(result["changes"][0]["diff"]["body_sha256_from"], H)
        self.assertEqual(result["changes"][0]["diff"]["body_sha256_to"], H2)

    def test_same_script_with_a_new_digest_is_a_low_change(self):
        result = derive([capture(1, scripts=[{"src": "https://www.example.com/app.js", "sha256": H}]),
                         capture(2, scripts=[{"src": "https://www.example.com/app.js", "sha256": H2}])])
        self.assertEqual(result["changes"][0]["severity"], "low")
        self.assertEqual(result["changes"][0]["diff"]["scripts_changed"], ["https://www.example.com/app.js"])
        self.assertEqual(result["changes"][0]["diff"]["scripts_added"], [])

    def test_diff_lists_are_capped_and_marked_truncated(self):
        many = [{"src": f"https://www.example.com/s{n:03d}.js"} for n in range(MAX_SCRIPTS)]
        diff = derive([capture(1), capture(2, scripts=many)])["changes"][0]["diff"]
        self.assertEqual(len(diff["scripts_added"]), MAX_DIFF_ITEMS)
        self.assertTrue(diff["truncated"])
        small = derive([capture(1), capture(2, scripts=many[:MAX_DIFF_ITEMS])])["changes"][0]["diff"]
        self.assertEqual((len(small["scripts_added"]), small["truncated"]), (MAX_DIFF_ITEMS, False))
        hosts = [{"src": f"https://h{n:03d}.example.net/x.js"} for n in range(MAX_DIFF_ITEMS + 5)]
        wide = derive([capture(1), capture(2, scripts=hosts)])["changes"][0]["diff"]
        self.assertEqual(len(wide["new_unattributed_hosts"]), MAX_DIFF_ITEMS)
        self.assertTrue(wide["truncated"])

    def test_view_lists_recent_history_with_counts_and_script_lists_only_for_the_latest_capture(self):
        page = [capture(n, body_sha256=f"{n:064x}", scripts=[{"src": f"https://www.example.com/{n}.js"}])
                for n in range(1, MAX_VIEW_CAPTURES + 21)]
        result = derive(page)
        self.assertEqual((result["capture_count"], result["change_count"]), (len(page), len(page) - 1))
        self.assertEqual([item["capture_id"] for item in result["captures"]],
                         [item["capture_id"] for item in page[-MAX_VIEW_CAPTURES:]])
        self.assertEqual([item["capture_id"] for item in result["changes"]],
                         [item["capture_id"] for item in page[-MAX_VIEW_CHANGES:]])
        self.assertTrue(result["history_truncated"])
        self.assertTrue(all("scripts" not in item and item["script_count"] == 1 for item in result["captures"]))
        self.assertEqual(result["latest_scripts"], page[-1]["scripts"])
        self.assertFalse(derive(page[:3])["history_truncated"])

    def test_the_largest_possible_view_fits_the_bridge_reply_limit(self):
        from app.web_monitoring_contracts import WebMonitoringWatchView

        # Every capture loads the maximum number of longest scripts, each on a new longest host, with the longest
        # escaped content type and redirect, so every change, capture and script list is as large as it can be.
        def host(n, k):
            return ".".join([f"h{n:04d}{k:03d}".ljust(60, "a"), "b" * 60, "c" * 60, "d" * 60, "example"])

        def maximal(n):
            scripts = [{"src": src, "sha256": H} for k in range(MAX_SCRIPTS)
                       for src in [f"https://{host(n, k)}/"]]
            scripts = [{"src": item["src"] + "p" * (512 - len(item["src"])), "sha256": H} for item in scripts]
            return capture(n, scripts=scripts, content_type="text/html;" + '"' * 190, screenshot_sha256=H2,
                           final_url="https://www.example.com/" + "q" * 488)
        page = [maximal(n) for n in range(1, MAX_CAPTURES_PER_WATCH + 1)]
        self.assertEqual({len(item["src"]) for item in page[0]["scripts"]}, {512})
        result = derive(page)
        watch = {"watch_id": WATCH["watch_id"], "site_id": "site-a", "url": "https://www.example.com/" + "w" * 2000,
                 "scheme": "https", "host": "www.example.com", "port": 443, "service_key": "tcp/443",
                 "source": "fixture-import", "asset_id": "a" * 160, "enabled": True, "revision": 2_000_000_000,
                 "created_by": "opr_" + "0" * 32, "created_at": T, "updated_at": T}
        view = WebMonitoringWatchView.model_validate({
            "site_id": "site-a", "watch": watch, "integrity_state": "consistent",
            "scope": {"scope_id": "scp_" + "2" * 32, "reason_code": "SCOPE_AUTHORIZED", "current": True},
            "captures_total": MAX_CAPTURES_PER_WATCH, "result": result,
            "exposure_context": {"source": "exposure-evidence", "asset_id": "a" * 160, "service_key": "tcp/443",
                                 "available": True, "exposure_state": "x" * 40, "reason_codes": ["R" * 64] * 20,
                                 "derivation_version": "v" * 64}})
        size = len(view.model_dump_json().encode("utf-8"))
        self.assertLess(size, 4 * 1024 * 1024 - 64 * 1024, size)

    def test_an_unchanged_capture_resets_the_change_streak(self):
        bodies = [1, 2, 3, 3, 4, 5]
        result = derive([capture(n, body_sha256=f"{body:064x}") for n, body in enumerate(bodies, start=1)])
        self.assertFalse(result["dynamic"])
        self.assertEqual([item["muted"] for item in result["changes"]], [False] * 4)

    def test_changed_script_body_is_low(self):
        script_watch = {**WATCH, "url": "https://www.example.com/app.js"}
        first = {**capture(1), **normalize_capture(script_watch, raw(content_type="text/javascript",
                                                                     source_record_id="s1"))}
        second = {**capture(2), **normalize_capture(script_watch, raw(content_type="text/javascript",
                                                                      body_sha256=H2, source_record_id="s2",
                                                                      captured_at=T + timedelta(hours=2)))}
        self.assertEqual(derive([first, second])["changes"][0]["severity"], "low")

    def test_failed_and_redirected_captures_are_history_but_never_compared(self):
        page = [capture(1), capture(2, status_code=503), capture(3, final_url="https://elsewhere.example/"),
                capture(4)]
        result = derive(page)
        self.assertEqual([item["comparison"] for item in result["captures"]],
                         ["baseline", "not-compared", "not-compared", "unchanged"])
        stub = derive([capture(1), capture(2, status_code=304)])
        self.assertEqual((stub["watch_state"], stub["reason_codes"], stub["changes"]),
                         ("no-content", ["WEB_NO_CONTENT"], []))
        self.assertEqual(derive(page[:2])["watch_state"], "fetch-failed")
        self.assertEqual(derive(page[:3])["watch_state"], "redirected-off-subject")
        self.assertEqual(derive(page[1:3])["baseline_capture_id"], None)

    def test_a_page_that_changes_on_every_check_is_muted_except_for_new_unattributed_hosts(self):
        page = [capture(n, body_sha256=f"{n:064x}") for n in range(1, DYNAMIC_AFTER + 3)]
        page.append(capture(DYNAMIC_AFTER + 3, body_sha256=f"{DYNAMIC_AFTER + 3:064x}",
                            scripts=[{"src": "https://cdn.vendor.example/x.js"}]))
        result = derive(page)
        muted = [item["muted"] for item in result["changes"]]
        self.assertEqual(muted, [False] * (DYNAMIC_AFTER - 1) + [True, True, False])
        self.assertTrue(result["dynamic"])
        self.assertIn("WEB_CHANGES_MUTED_DYNAMIC", result["reason_codes"])
        # An unchanged capture resets the streak, but a page once dynamic stays dynamic.
        calm = derive(page[:DYNAMIC_AFTER - 1] + [capture(50, body_sha256=f"{DYNAMIC_AFTER - 1:064x}",
                                                          at=T + timedelta(days=3))])
        self.assertFalse(calm["dynamic"])

    def test_cutoff_excludes_later_recordings_and_withdrawals_apply_from_their_time(self):
        first, second = capture(1), capture(2, body_sha256=H2)
        withdrawal = {"capture_id": second["capture_id"], "occurred_at": T + timedelta(days=2),
                      "actor_id": "opr_" + "0" * 32, "reason": "wrong page"}
        before = derive([first, second], as_of=second["recorded_at"])
        self.assertEqual([item["capture_id"] for item in before["captures"]], [first["capture_id"]])
        at_recording = derive([first, second], [withdrawal], as_of=second["recorded_at"] + timedelta(microseconds=1))
        self.assertEqual(at_recording["watch_state"], "changed")
        # A withdrawal exactly at the cutoff is not yet known at it.
        at_withdrawal = derive([first, second], [withdrawal], as_of=withdrawal["occurred_at"])
        self.assertEqual(at_withdrawal["watch_state"], "changed")
        later = derive([first, second], [withdrawal])
        self.assertEqual(later["watch_state"], "baseline")
        self.assertEqual([item["state_at_cutoff"] for item in later["captures"]], ["active", "withdrawn"])
        self.assertEqual(later["changes"], [])

    def test_inconsistent_history_concludes_nothing(self):
        for consistent, marks in ((False, "consistent"), (True, "inconsistent")):
            rows = [{**capture(1), "integrity_state": marks}]
            result = derive(rows, consistent=consistent, withheld=2)
            self.assertEqual((result["watch_state"], result["reason_codes"], result["changes"], result["captures"]),
                             ("unknown", ["WEB_HISTORY_INCONSISTENT"], [], []))
            # Nothing of an untrusted history is disclosed, whatever its rows claim; it is all withheld.
            self.assertEqual(result["withheld_captures"], 3)

    def test_scope_not_current_withholds_every_capture(self):
        result = derive([capture(1), capture(2, body_sha256=H2)], scope_current=False, withheld=2)
        self.assertEqual(result["watch_state"], "unknown")
        self.assertEqual(result["reason_codes"], ["WEB_SCOPE_NOT_CURRENT"])
        self.assertEqual((result["captures"], result["changes"], result["withheld_captures"]), ([], [], 2))
        self.assertIsNone(result["content_hash"])

    def test_cutoff_must_be_aware(self):
        with self.assertRaises(WebMonitoringValueError):
            derive([], as_of=T.replace(tzinfo=None))


def history(captures, *, withdrawn=(), pauses=()):
    """The events the store would write for ``captures`` (and optional withdrawals and pauses)."""

    watch = {**WATCH, "enabled": True}
    events, previous, enabled = [], GENESIS_DIGEST, True

    def add(event_type, at, *, capture_id=None, subject):
        nonlocal previous
        event = {"watch_id": WATCH["watch_id"], "site_id": "site-a", "revision": len(events) + 1,
                 "event_type": event_type, "capture_id": capture_id, "subject_digest": subject,
                 "actor_id": "opr_" + "0" * 32, "reason": "fixture", "occurred_at": at,
                 "previous_digest": previous}
        event["event_digest"] = event_digest(event)
        previous = event["event_digest"]
        events.append(event)

    add("created", watch["created_at"], subject=watch_state_digest({**watch, "enabled": True}))
    for item in captures:
        add("capture-recorded", item["recorded_at"], capture_id=item["capture_id"], subject=capture_digest(item))
    for item in captures:
        if item["capture_id"] in withdrawn:
            add("capture-withdrawn", T + timedelta(days=5), capture_id=item["capture_id"],
                subject=capture_digest(item))
    for at in pauses:
        enabled = not enabled
        add("paused" if not enabled else "resumed", at, subject=watch_state_digest({**watch, "enabled": enabled}))
    return {**watch, "enabled": enabled, "revision": len(events)}, events


def chain(steps):
    """A correctly digested chain for arbitrary steps: (type, at, capture, enabled_after[, actor])."""

    base = dict(WATCH)
    events, previous, enabled = [], GENESIS_DIGEST, True
    for step in steps:
        event_type, at, item, enabled_after = step[:4]
        actor = step[4] if len(step) > 4 else "opr_" + "0" * 32
        enabled = enabled_after
        subject = capture_digest(item) if item is not None else watch_state_digest({**base, "enabled": enabled})
        event = {"watch_id": WATCH["watch_id"], "site_id": "site-a", "revision": len(events) + 1,
                 "event_type": event_type, "capture_id": item["capture_id"] if item is not None else None,
                 "subject_digest": subject, "actor_id": actor, "reason": "fixture", "occurred_at": at,
                 "previous_digest": previous}
        event["event_digest"] = event_digest(event)
        previous = event["event_digest"]
        events.append(event)
    return {**base, "enabled": enabled, "revision": len(events)}, events


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self.captures = [capture(1), capture(2, body_sha256=H2)]

    def test_history_the_store_would_write_is_consistent(self):
        watch, events = history(self.captures, withdrawn={self.captures[1]["capture_id"]},
                                pauses=(T + timedelta(days=6), T + timedelta(days=7)))
        ok, marked = check_history(watch, self.captures, events)
        self.assertTrue(ok)
        self.assertTrue(all(item["integrity_state"] == "consistent" for item in marked))
        empty_watch, empty_events = history([])
        self.assertTrue(check_history(empty_watch, [], empty_events)[0])
        self.assertFalse(check_history(None, [], empty_events)[0])
        self.assertTrue(check_history(None, [], [])[0])

    def test_any_edit_marks_the_whole_watch_inconsistent(self):
        watch, events = history(self.captures)
        tampers = {
            "capture field": lambda w, c, e: c[0].__setitem__("body_sha256", H3),
            "capture scope revision": lambda w, c, e: c[1].__setitem__("scope_revision", 9),
            "capture recorder": lambda w, c, e: c[1].__setitem__("recorded_by", "opr_" + "9" * 32),
            "capture time": lambda w, c, e: c[1].__setitem__("recorded_at", c[1]["recorded_at"] + timedelta(seconds=1)),
            "event reason": lambda w, c, e: e[1].__setitem__("reason", "edited"),
            "event removed": lambda w, c, e: e.pop(),
            "watch url": lambda w, c, e: w.__setitem__("url", "https://www.example.com/admin"),
            "watch enabled": lambda w, c, e: w.__setitem__("enabled", False),
            "watch creator": lambda w, c, e: w.__setitem__("created_by", "opr_" + "9" * 32),
            "watch creation time": lambda w, c, e: w.__setitem__("created_at", T),
            "watch scheme": lambda w, c, e: w.__setitem__("scheme", "http"),
            "watch revision": lambda w, c, e: w.__setitem__("revision", 2),
            "extra capture": lambda w, c, e: c.append(capture(3)),
            "chain relinked": lambda w, c, e: e[2].__setitem__("previous_digest", GENESIS_DIGEST),
        }
        for name, tamper in tampers.items():
            with self.subTest(name=name):
                w, c, e = dict(watch), [dict(item) for item in self.captures], [dict(item) for item in events]
                tamper(w, c, e)
                ok, marked = check_history(w, c, e)
                self.assertFalse(ok)
                self.assertTrue(all(item["integrity_state"] == "inconsistent" for item in marked))

    def test_histories_the_store_could_not_have_written_are_inconsistent_even_with_a_valid_chain(self):
        first, second = self.captures
        early = capture(3, at=T - timedelta(hours=5))
        created = ("created", T - timedelta(days=1), None, True)
        shapes = {
            "withdrawal before its recording": ([first], [created, ("capture-withdrawn", T, first, True),
                                                          ("capture-recorded", first["recorded_at"], first, True)]),
            "time goes backwards": ([first, early], [created, ("capture-recorded", first["recorded_at"], first, True),
                                                     ("capture-recorded", early["recorded_at"], early, True)]),
            "second created": ([], [created, ("created", T, None, True)]),
            "pause while paused": ([], [created, ("paused", T, None, False), ("paused", T, None, False)]),
            "resume while active": ([], [created, ("resumed", T, None, True)]),
            "recorded twice": ([first], [created, ("capture-recorded", first["recorded_at"], first, True),
                                         ("capture-recorded", first["recorded_at"], first, True)]),
            "withdrawn twice": ([first], [created, ("capture-recorded", first["recorded_at"], first, True),
                                          ("capture-withdrawn", T + timedelta(days=1), first, True),
                                          ("capture-withdrawn", T + timedelta(days=1), first, True)]),
            "not starting with created": ([first], [("capture-recorded", first["recorded_at"], first, True)]),
            "recorded by someone else": ([second], [created, ("capture-recorded", second["recorded_at"], second, True,
                                                              "opr_" + "9" * 32)]),
            "created by someone else": ([], [("created", T - timedelta(days=1), None, True, "opr_" + "9" * 32)]),
            "created at another time": ([], [("created", T, None, True)]),
        }
        for name, (captures, steps) in shapes.items():
            with self.subTest(name=name):
                watch, events = chain(steps)
                self.assertFalse(check_history(watch, captures, events)[0])
        # The same helper builds a valid history, so the refusals above come from the shapes.
        watch, events = chain([created, ("capture-recorded", first["recorded_at"], first, True),
                               ("paused", T + timedelta(days=1), None, False)])
        self.assertTrue(check_history(watch, [first], events)[0])

    def test_recomputed_digest_after_an_edit_is_still_detected_by_the_chain(self):
        watch, events = history(self.captures)
        edited = [dict(item) for item in self.captures]
        edited[0]["body_sha256"] = H3
        events = [dict(item) for item in events]
        events[1]["subject_digest"] = capture_digest(edited[0])
        events[1]["event_digest"] = event_digest(events[1])
        self.assertFalse(check_history(watch, edited, events)[0])


SCOPE_ID = "scp_" + "2" * 32
APPROVED = T - timedelta(days=2)
EXPIRES = APPROVED + timedelta(days=30)
TICK = timedelta(microseconds=1)


def scope_event(revision, event_type, at, *, expires_at=None):
    """One synthetic external scope event, with only the fields the approval rule reads."""

    return {"revision": revision, "event_type": event_type, "occurred_at": at, "expires_at": expires_at}


def scope_record(*, revision=2, approved_at=APPROVED, expires_at=EXPIRES, status="verified"):
    """A synthetic scope row and the latest event that wrote it exactly, so the guard trusts the record."""

    row = {"scope_id": SCOPE_ID, "site_id": "site-a", "revision": revision, "status": status, "scope_type": "fqdn",
           "scope_value": WATCH["host"], "allowed_capabilities": ["provider-observation-lookup"],
           "blocked_providers": [], "retention_days": 30, "raw_payload_retention": "discard",
           "verification_method": "owner-attestation", "evidence_reference": "DOC-1",
           "evidence_covers": [WATCH["host"]], "approved_at": approved_at, "expires_at": expires_at,
           "reason": "attested", "principal": None, "actor_verification": None, "requester_label": "sam",
           "approver_label": "alex", "updated_at": approved_at}
    latest = {**{field: row[field] for field in RECORD_FIELDS}, "occurred_at": approved_at, "actor_label": "alex"}
    return row, latest


def guarded_view(captures, scope_events, *, at, row=None, latest=None):
    """The store's read pipeline without a database: guard at ``at``, disclose, then derive."""

    if row is None:
        row, latest = scope_record()
    decision = evaluate_guard(row, latest, capability=CAPABILITY, provider=WATCH["source"], at=at)
    start = approval_start(scope_events)
    known = [item for item in captures if item["recorded_at"] < at]
    shown = [item for item in known if disclosed(item, decision, start)]
    result = derive_watch(shown, [], as_of=at, history_consistent=True, scope_current=bool(decision["allowed"]),
                          withheld=len(known) - len(shown))
    return decision, result


class ScopeApprovalTests(unittest.TestCase):
    """When the approval that disclosed a capture began, and when it ends; synthetic scope events only."""

    def test_no_verification_means_no_approval(self):
        self.assertIsNone(approval_start([]))
        self.assertIsNone(approval_start([scope_event(1, "proposed", APPROVED - timedelta(hours=1))]))
        self.assertIsNone(approval_start([scope_event(1, "proposed", APPROVED - timedelta(hours=1)),
                                          scope_event(2, "rejected", APPROVED)]))

    def test_a_verification_starts_the_approval_at_its_revision(self):
        events = [scope_event(1, "proposed", APPROVED - timedelta(hours=1)),
                  scope_event(2, "verified", APPROVED, expires_at=EXPIRES)]
        self.assertEqual(approval_start(events), 2)

    def test_a_renewal_continues_only_while_strictly_before_the_previous_expiry(self):
        base = [scope_event(1, "proposed", APPROVED - timedelta(hours=1)),
                scope_event(2, "verified", APPROVED, expires_at=EXPIRES)]
        cases = {"well before": (EXPIRES - timedelta(days=1), 2), "one tick before": (EXPIRES - TICK, 2),
                 "exactly at expiry": (EXPIRES, 3), "one tick after": (EXPIRES + TICK, 3),
                 "long after": (EXPIRES + timedelta(days=90), 3)}
        for name, (at, start) in cases.items():
            with self.subTest(name=name):
                renewal = scope_event(3, "renewed", at, expires_at=at + timedelta(days=30))
                self.assertEqual(approval_start(base + [renewal]), start)

    def test_renewal_continuity_is_judged_against_the_immediately_previous_approval(self):
        second_expiry = EXPIRES - timedelta(days=1) + timedelta(days=30)
        events = [scope_event(1, "proposed", APPROVED - timedelta(hours=1)),
                  scope_event(2, "verified", APPROVED, expires_at=EXPIRES),
                  scope_event(3, "renewed", EXPIRES - timedelta(days=1), expires_at=second_expiry)]
        # Past the first expiry but before the second: the chain of approvals is unbroken.
        self.assertEqual(approval_start(events + [scope_event(4, "renewed", EXPIRES + timedelta(days=1),
                                                              expires_at=second_expiry + timedelta(days=30))]), 2)
        # At the second expiry the chain has lapsed, however recently the first renewal happened.
        self.assertEqual(approval_start(events + [scope_event(4, "renewed", second_expiry,
                                                              expires_at=second_expiry + timedelta(days=30))]), 4)

    def test_a_renewal_without_a_recorded_previous_expiry_starts_a_new_approval(self):
        self.assertEqual(approval_start([scope_event(1, "renewed", APPROVED, expires_at=EXPIRES)]), 1)
        self.assertEqual(approval_start([scope_event(1, "verified", APPROVED, expires_at=None),
                                         scope_event(2, "renewed", APPROVED + timedelta(days=1),
                                                     expires_at=EXPIRES)]), 2)

    def test_a_reverification_after_rejection_starts_a_new_approval(self):
        events = [scope_event(1, "proposed", APPROVED - timedelta(hours=1)),
                  scope_event(2, "verified", APPROVED, expires_at=EXPIRES),
                  scope_event(3, "rejected", APPROVED + timedelta(days=1)),
                  scope_event(4, "proposed", APPROVED + timedelta(days=2)),
                  scope_event(5, "verified", APPROVED + timedelta(days=3), expires_at=EXPIRES + timedelta(days=3))]
        self.assertEqual(approval_start(events), 5)

    def test_disclosure_needs_a_current_decision_for_the_same_scope_at_or_after_the_approval_start(self):
        allowed = {"allowed": True, "scope_id": SCOPE_ID, "revision": 4, "reason_code": "SCOPE_AUTHORIZED"}
        record = {"scope_id": SCOPE_ID, "scope_revision": 3}
        self.assertTrue(disclosed(record, allowed, 3))
        self.assertTrue(disclosed(record, allowed, 2))
        cases = {"one revision before the approval": (record, allowed, 4),
                 "no approval": (record, allowed, None),
                 "decision refused": (record, {**allowed, "allowed": False, "reason_code": "SCOPE_EXPIRED"}, 3),
                 "another scope": ({**record, "scope_id": "scp_" + "3" * 32}, allowed, 3)}
        for name, (item, decision, start) in cases.items():
            with self.subTest(name=name):
                self.assertFalse(disclosed(item, decision, start))

    def test_evidence_is_disclosed_until_the_instant_the_verified_scope_expires(self):
        events = [scope_event(1, "proposed", APPROVED - timedelta(hours=1)),
                  scope_event(2, "verified", APPROVED, expires_at=EXPIRES)]
        captures = [capture(1), capture(2, body_sha256=H2)]
        decision, result = guarded_view(captures, events, at=EXPIRES - TICK)
        self.assertEqual((decision["allowed"], decision["reason_code"]), (True, "SCOPE_AUTHORIZED"))
        self.assertEqual((result["watch_state"], result["withheld_captures"], len(result["captures"])),
                         ("changed", 0, 2))
        for at in (EXPIRES, EXPIRES + TICK, EXPIRES + timedelta(days=365)):
            with self.subTest(at=at):
                decision, result = guarded_view(captures, events, at=at)
                self.assertEqual((decision["allowed"], decision["reason_code"]), (False, "SCOPE_EXPIRED"))
                self.assertEqual((result["watch_state"], result["reason_codes"], result["captures"],
                                  result["changes"], result["content_hash"], result["latest_scripts"],
                                  result["withheld_captures"]),
                                 ("unknown", ["WEB_SCOPE_NOT_CURRENT"], [], [], None, [], 2))

    def test_after_a_lapse_and_late_renewal_only_captures_of_the_new_approval_are_disclosed(self):
        renewed_at = EXPIRES + timedelta(days=1)
        events = [scope_event(1, "proposed", APPROVED - timedelta(hours=1)),
                  scope_event(2, "verified", APPROVED, expires_at=EXPIRES),
                  scope_event(3, "renewed", renewed_at, expires_at=renewed_at + timedelta(days=30))]
        row, latest = scope_record(revision=3, approved_at=renewed_at, expires_at=renewed_at + timedelta(days=30))
        old = capture(1)
        fresh = {**capture(2, at=renewed_at + timedelta(hours=1)), "scope_revision": 3}
        _, result = guarded_view([old, fresh], events, at=renewed_at + timedelta(days=2), row=row, latest=latest)
        self.assertEqual([item["capture_id"] for item in result["captures"]], [fresh["capture_id"]])
        self.assertEqual((result["watch_state"], result["baseline_capture_id"], result["withheld_captures"]),
                         ("baseline", fresh["capture_id"], 1))
        # A renewal one tick before the lapse keeps the earlier capture disclosed.
        on_time = EXPIRES - TICK
        events[2] = scope_event(3, "renewed", on_time, expires_at=on_time + timedelta(days=30))
        row, latest = scope_record(revision=3, approved_at=on_time, expires_at=on_time + timedelta(days=30))
        _, result = guarded_view([old, fresh], events, at=renewed_at + timedelta(days=2), row=row, latest=latest)
        self.assertEqual((result["watch_state"], result["baseline_capture_id"], result["withheld_captures"]),
                         ("unchanged", old["capture_id"], 0))


class ReplayIdentityTests(unittest.TestCase):
    """The request digest decides whether an import is an identical replay; synthetic captures only."""

    def test_the_same_import_always_yields_the_same_record(self):
        scripts = [{"src": "https://cdn.vendor.example/lib.js", "sha256": H2}, {"inline_sha256": H3}]
        first = normalize_capture(WATCH, raw(scripts=scripts, screenshot_sha256=H2))
        second = normalize_capture(WATCH, raw(scripts=[dict(item) for item in scripts], screenshot_sha256=H2))
        self.assertEqual(first, second)
        self.assertEqual(json.dumps(first, default=str, sort_keys=True),
                         json.dumps(second, default=str, sort_keys=True))

    def test_equivalent_spellings_of_one_observation_are_one_replay(self):
        base = normalize_capture(WATCH, raw(scripts=[{"src": "https://cdn.vendor.example/lib.js?v=1&key=AAA"},
                                                     {"inline_sha256": H3}]))
        equivalents = {
            "same instant in another offset": raw(captured_at=T.astimezone(timezone(timedelta(hours=5, minutes=30))),
                                                  scripts=[{"src": "https://cdn.vendor.example/lib.js?v=1&key=AAA"},
                                                           {"inline_sha256": H3}]),
            "scripts in another order": raw(scripts=[{"inline_sha256": H3},
                                                     {"src": "https://cdn.vendor.example/lib.js?v=1&key=AAA"}]),
            "another query value": raw(scripts=[{"src": "https://cdn.vendor.example/lib.js?v=2&key=BBB"},
                                                {"inline_sha256": H3}]),
            "escaped unreserved path": raw(scripts=[{"src": "https://CDN.vendor.example/%6Cib.js?k=CCC"},
                                                    {"inline_sha256": H3}]),
        }
        for name, value in equivalents.items():
            with self.subTest(name=name):
                replay = normalize_capture(WATCH, value)
                self.assertEqual(replay["request_sha256"], base["request_sha256"])
                self.assertNotIn("BBB", repr(replay))
                self.assertNotIn("CCC", repr(replay))

    def test_any_recorded_difference_is_a_different_request(self):
        base = normalize_capture(WATCH, raw())
        changes = {
            "captured one tick later": {"captured_at": T + TICK}, "record id": {"source_record_id": "rec-2"},
            "status": {"status_code": 203}, "body": {"body_sha256": H2}, "size": {"body_bytes": 1201},
            "size unknown": {"body_bytes": None}, "truncated": {"truncated": True},
            "content type": {"content_type": "text/html"}, "screenshot": {"screenshot_sha256": H2},
            "same-subject redirect": {"final_url": "https://www.example.com/login/"},
            "script added": {"scripts": [{"inline_sha256": H3}]},
            "script digest": {"scripts": [{"src": "https://cdn.vendor.example/lib.js", "sha256": H}]},
        }
        seen = {base["request_sha256"]}
        for name, change in changes.items():
            with self.subTest(name=name):
                digest = normalize_capture(WATCH, raw(**change))["request_sha256"]
                self.assertNotIn(digest, seen)
                seen.add(digest)

    def test_content_a_failed_fetch_does_not_keep_cannot_make_its_replay_differ(self):
        failed = normalize_capture(WATCH, raw(status_code=503))
        for change in ({"body_sha256": H2}, {"body_bytes": 7}, {"truncated": True}, {"content_type": "text/plain"},
                       {"screenshot_sha256": H2}, {"scripts": [{"inline_sha256": H3}]}):
            with self.subTest(change=change):
                self.assertEqual(normalize_capture(WATCH, raw(status_code=503, **change))["request_sha256"],
                                 failed["request_sha256"])
        # What it does keep still distinguishes it.
        for change in ({"status_code": 504}, {"captured_at": T + TICK}, {"source_record_id": "rec-2"}):
            with self.subTest(change=change):
                self.assertNotEqual(normalize_capture(WATCH, raw(**{"status_code": 503, **change}))["request_sha256"],
                                    failed["request_sha256"])

    def test_the_request_digest_binds_the_source_and_never_the_watch_identity(self):
        other_watch = {**WATCH, "watch_id": "wmw_" + "9" * 32, "site_id": "site-b"}
        self.assertEqual(normalize_capture(other_watch, raw())["request_sha256"],
                         normalize_capture(WATCH, raw())["request_sha256"])
        # The store, not the digest, refuses one record identity replayed onto another watch.
        moved = {**WATCH, "source": "other-import"}
        self.assertNotEqual(normalize_capture(moved, raw(source="other-import"))["request_sha256"],
                            normalize_capture(WATCH, raw())["request_sha256"])

    def test_a_replay_stored_as_a_second_row_or_a_second_recording_is_inconsistent(self):
        # The store answers a replay with the original and writes nothing; any duplicate it left is detected.
        page = [capture(1), capture(2, body_sha256=H2)]
        watch, events = history(page)
        self.assertTrue(check_history(watch, page, events)[0])
        self.assertFalse(check_history(watch, page + [dict(page[1])], events)[0])
        twice, twice_events = chain([("created", WATCH["created_at"], None, True)]
                                    + [("capture-recorded", item["recorded_at"], item, True) for item in page]
                                    + [("capture-recorded", page[1]["recorded_at"], page[1], True)])
        self.assertFalse(check_history(twice, page, twice_events)[0])


class BoundaryTests(unittest.TestCase):
    def test_rules_module_imports_no_network_or_process_capability(self):
        source = pathlib.Path(__file__).resolve().parents[1] / "app" / "web_monitoring.py"
        imported = set()
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                imported.add(node.module)
        roots = {name.split(".")[0] for name in imported}
        self.assertFalse(roots & {"socket", "http", "urllib3", "requests", "httpx", "subprocess", "ssl",
                                  "aiohttp", "asyncio", "smtplib", "ftplib"})
        # Only URL parsing from urllib; never urllib.request or urllib.error.
        self.assertEqual({name for name in imported if name.startswith("urllib")}, {"urllib.parse"})


if __name__ == "__main__":
    unittest.main()
