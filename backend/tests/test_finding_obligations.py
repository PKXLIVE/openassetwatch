"""Unit tests of finding obligation policy that need no database: backoff, redaction, cursors, the drainer."""

from __future__ import annotations

import os
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from app import finding_obligations as fo


class BackoffTests(unittest.TestCase):
    def test_backoff_doubles_from_the_base_with_bounded_jitter_and_a_cap(self) -> None:
        for failures in range(1, 12):
            with self.subTest(failures=failures):
                base = min(fo.RETRY_CAP_SECONDS, fo.RETRY_BASE_SECONDS * 2 ** (failures - 1))
                delay = fo.retry_delay("obl_" + "a" * 32, failures).total_seconds()
                self.assertGreaterEqual(delay, base)
                self.assertLessEqual(delay, min(fo.RETRY_CAP_SECONDS, base * (1 + fo.RETRY_JITTER_FRACTION)))
        self.assertEqual(fo.retry_delay("obl_" + "a" * 32, 1).total_seconds() // 60, 1)
        self.assertEqual(fo.retry_delay("obl_" + "a" * 32, 40).total_seconds(), fo.RETRY_CAP_SECONDS)

    def test_jitter_is_stable_per_unit_and_spreads_units(self) -> None:
        units = ["obl_" + f"{index:032x}" for index in range(50)]
        self.assertEqual([fo.retry_delay(unit, 2) for unit in units], [fo.retry_delay(unit, 2) for unit in units])
        self.assertGreater(len({fo.retry_delay(unit, 2) for unit in units}), 40)

    def test_the_policy_matches_the_approved_bounds(self) -> None:
        self.assertEqual((fo.MAX_AUTOMATIC_ATTEMPTS, fo.LEASE_SECONDS, fo.RETRY_BASE_SECONDS, fo.RETRY_CAP_SECONDS),
                         (5, 900, 60, 900))
        self.assertEqual((fo.MAX_RUNNING_PER_SITE, fo.MAX_RUNNING_TOTAL, fo.MAX_CLAIMS_PER_PASS), (1, 2, 8))
        self.assertLess(fo.LEASE_SECONDS, fo.DEADLINE_SECONDS)


class RedactionTests(unittest.TestCase):
    def test_a_failure_is_recorded_by_class_never_by_message(self) -> None:
        class Odd(Exception):
            pass

        Odd.__name__ = "Odd<script>\nname with spaces"
        self.assertEqual(fo.failure_class(RuntimeError("password=hunter2 at /srv/db")), "RuntimeError")
        self.assertEqual(fo.failure_class(Odd("secret")), "Oddscriptnamewithspaces")
        self.assertLessEqual(len(fo.failure_class(type("E" * 200, (Exception,), {})())), 80)

    def test_only_well_formed_unit_ids_are_looked_up(self) -> None:
        self.assertTrue(fo.valid_obligation_id("obl_" + "0" * 32))
        for value in ("obl_" + "0" * 31, "OBL_" + "0" * 32, "obl_" + "g" * 32, "obl_" + "0" * 32 + "\n", None, 7):
            self.assertFalse(fo.valid_obligation_id(value), value)


class CursorTests(unittest.TestCase):
    def test_a_cursor_is_bound_to_the_site_it_was_issued_for(self) -> None:
        created = datetime(2026, 12, 1, tzinfo=timezone.utc)
        cursor = fo.SqlFindingObligationStore._cursor("site-a", created, "obl_" + "1" * 32)
        self.assertEqual(fo.SqlFindingObligationStore._decode_cursor("site-a", cursor), (created, "obl_" + "1" * 32))
        for site, value in (("site-b", cursor), ("site-a", "not-a-cursor"), ("site-a", cursor[:-2])):
            with self.subTest(site=site, value=value), self.assertRaises(ValueError):
                fo.SqlFindingObligationStore._decode_cursor(site, value)


class DrainerTests(unittest.TestCase):
    def test_the_drainer_runs_at_startup_then_periodically_and_stops_on_shutdown(self) -> None:
        from app import main

        passes = threading.Semaphore(0)
        with patch.object(main, "recover_finding_obligations_best_effort", side_effect=lambda **_: passes.release()):
            drainer = main.FindingObligationDrainer(interval_seconds=0.05)
            drainer.start()
            # Immediately (no event needed), then again on its own.
            self.assertTrue(passes.acquire(timeout=5))
            self.assertTrue(passes.acquire(timeout=5))
            drainer.stop()
        self.assertFalse(drainer._thread.is_alive())

    def test_the_interval_comes_from_the_environment_and_zero_disables_it(self) -> None:
        from app import main

        cases = {"": 30.0, "5": 5.0, "0.01": 1.0, "999999": 3600.0, "not-a-number": 30.0}
        for raw, expected in cases.items():
            with self.subTest(raw=raw), patch.dict(os.environ, {main.FINDING_RECOVERY_INTERVAL_ENV: raw}):
                self.assertEqual(main.FindingObligationDrainer.from_environment().interval_seconds, expected)
        for raw in ("0", "-1"):
            with self.subTest(raw=raw), patch.dict(os.environ, {main.FINDING_RECOVERY_INTERVAL_ENV: raw}):
                self.assertIsNone(main.FindingObligationDrainer.from_environment())

    def test_a_failing_pass_never_stops_the_drainer(self) -> None:
        from app import main

        calls = threading.Semaphore(0)

        def failing(**_: object) -> None:
            calls.release()
            raise RuntimeError("database unavailable")

        with patch("app.vulnerability_service.recover_finding_obligations", side_effect=failing):
            drainer = main.FindingObligationDrainer(interval_seconds=0.05)
            drainer.start()
            self.assertTrue(calls.acquire(timeout=5))
            self.assertTrue(calls.acquire(timeout=5))
            drainer.stop()

    def test_the_application_lifespan_starts_and_joins_the_drainer(self) -> None:
        import asyncio

        from app import main

        events: list[str] = []

        class Recording:
            def start(self) -> None:
                events.append("start")

            def stop(self) -> None:
                events.append("stop")

        async def lifecycle() -> None:
            async with main.application_lifespan(main.app):
                events.append("serving")

        with patch.object(main, "ensure_schema_ready"), patch.object(main, "get_engine"), \
                patch.object(main.FindingObligationDrainer, "from_environment", return_value=Recording()):
            asyncio.run(lifecycle())
        self.assertEqual(events, ["start", "serving", "stop"])


if __name__ == "__main__":
    unittest.main()
