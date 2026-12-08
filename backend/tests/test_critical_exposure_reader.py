"""Completeness, ordering, isolation and time boundaries of the critical exposure reader.

The stores are in-memory stand-ins with the same site-scoped call shapes as the
SQL stores, so the reader's own paging, limits and linkage are exercised.
"""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from app import critical_exposure_service as service
from app.critical_exposure_service import CriticalExposureReader


NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
SITE = "site-a"
OTHER = "site-b"
BAND = {"act-now": 1, "prioritize": 2, "plan": 3, "monitor": 4}
SEVERITY = {"critical": 1, "high": 2, "medium": 3, "low": 4}


def fid(number: int) -> str:
    return "fnd_" + f"{number:032x}"


def mid(number: int) -> str:
    return "vmt_" + f"{number:032x}"


def cve(number: int) -> str:
    return f"CVE-2099-{number:05d}"


def decision(number: int, site: str = SITE, **updates):
    value = {
        "finding_id": fid(number),
        "site_id": site,
        "asset_id": f"asset-{number}",
        "finding_rule_id": "vulnerable-component",
        "decision_state": "current",
        "ruleset_version": "oaw.decision.rules.v2",
        "decision_rule_id": "confirmed-vulnerability",
        "action_band": "plan",
        "urgency": "scheduled",
        "severity": "high",
        "exploitation_status": "unknown",
        "asset_importance": "standard",
        "evidence_freshness": "fresh",
        "reason_codes": ["VULNERABILITY_CONFIRMED"],
        "evaluated_at": NOW - timedelta(hours=1),
    }
    value.update(updates)
    return value


def match(number: int, site: str = SITE, **updates):
    value = {
        "match_id": mid(number),
        "site_id": site,
        "asset_id": f"asset-{number}",
        "component_id": "cmp_" + f"{number:032x}",
        "component_name": "Git",
        "ecosystem": "generic",
        "match_status": "affected",
        "matched_identifier": "reviewed-product:git-scm/git@pmap-git-for-windows@r1",
        "installed_version": "2.49.0",
        "affected_range": ">=2.0.0, <2.49.1",
        "fixed_version": "2.49.1",
        "advisory_id": "adv_" + f"{number:032x}",
        "source": "controlled-fixture",
        "source_record_id": f"OAW-SYNTHETIC-2099-{number:04d}",
        "advisory_checksum": "c" * 64,
        "engine_version": "oaw.vulnerabilities.v1",
        "aliases": [cve(number)],
        "evidence_ids": [],
        "evaluated_at": NOW - timedelta(hours=1),
    }
    value.update(updates)
    return value


class Decisions:
    def __init__(self, items):
        self.items = list(items)
        self.calls = 0

    def list_decisions(self, *, site_id, decision_state, limit, offset, authorized_sites, **_):
        self.calls += 1
        rows = [
            item
            for item in self.items
            if item["site_id"] == site_id and item["site_id"] in authorized_sites
            and item["decision_state"] == decision_state
        ]
        rows.sort(key=lambda item: (BAND[item["action_band"]], SEVERITY[item["severity"]], item["finding_id"]))
        page = rows[offset : offset + limit]
        return {"items": page, "total": len(rows), "truncated": offset + len(page) < len(rows)}

    def get_decision(self, finding_id):
        return next((dict(item) for item in self.items if item["finding_id"] == finding_id), None)


class Findings:
    def __init__(self, decisions):
        self.items = {
            item["finding_id"]: {
                "finding_id": item["finding_id"],
                "site_id": item["site_id"],
                "asset_id": item["asset_id"],
                "recommendation": "Upgrade.",
                "evidence": [
                    {"evidence_ref": "vmt_" + item["finding_id"][4:], "evidence_type": "vulnerability-match"}
                ],
            }
            for item in decisions
        }

    def get_finding(self, finding_id):
        return self.items.get(finding_id)


class Matches:
    """A match listing; ``filler`` puts that many unrelated matches ahead of one asset's real match."""

    def __init__(self, matches, filler=None):
        self.matches = {item["match_id"]: item for item in matches}
        self.filler = filler or {}

    def list_matches(self, *, site_id=None, asset_id=None, match_ids=None, limit=50, offset=0,
                     authorized_sites=None, **_):
        rows = [item for item in self.matches.values() if item["site_id"] == site_id
                and (authorized_sites is None or item["site_id"] in authorized_sites)]
        if asset_id is not None:
            rows = [item for item in rows if item["asset_id"] == asset_id]
        if match_ids is not None:
            wanted = set(match_ids)
            rows = [item for item in rows if item["match_id"] in wanted]
        elif asset_id in self.filler:
            rows = [
                match(900_000 + index, asset_id=asset_id, match_status="not-affected")
                for index in range(self.filler[asset_id])
            ] + rows
        page = rows[offset : offset + limit]
        return {"items": page, "total": len(rows), "truncated": offset + len(page) < len(rows)}


class Exposure:
    def __init__(self, services=None):
        self.services = services or {}

    def asset_service_keys(self, site_id, *, asset_id, limit=64):
        return sorted(self.services.get((site_id, asset_id), {}))[: max(1, min(limit, 256))]

    def service_exposure(self, site_id, *, asset_id, protocol, port, as_of):
        state = self.services[(site_id, asset_id)][f"{protocol}/{port}"]
        return {"service_key": f"{protocol}/{port}", "exposure_state": state, "reason_codes": [], "boundaries": []}


class Kev:
    def __init__(self, listed=()):
        self.listed = set(listed)
        self.status_now = []

    def public_catalog_status(self, *, now=None):
        self.status_now.append(now)
        return {
            "freshness": "fresh",
            "active_catalog": {"catalog_version": "2026.12.01", "catalog_date_released": NOW - timedelta(days=2)},
        }

    def active_catalog_activated_at(self):
        return NOW - timedelta(days=1)

    def get_record(self, cve_id):
        return {"kev_record_id": "kev_" + cve_id[-5:].rjust(32, "0"), "cve_id": cve_id} if cve_id in self.listed else None


def assets(*, site_id, authorized_sites, asset_ids):
    return [
        {"asset_id": asset_id, "site_id": site_id, "metadata": {}, "last_seen_at": NOW - timedelta(hours=2)}
        for asset_id in asset_ids
    ]


def reader(decisions, *, matches=None, exposure=None, kev=None, **options):
    return CriticalExposureReader(
        decision_store=Decisions(decisions),
        finding_store=Findings(decisions),
        vulnerability_store=matches or Matches([match(item["finding_id"] and int(item["finding_id"][4:], 16),
                                                      site=item["site_id"]) for item in decisions]),
        exposure_store=exposure or Exposure(),
        kev_store=kev or Kev(),
        list_assets=assets,
        **options,
    )


class OrderingAndCompletenessTests(unittest.TestCase):
    def setUp(self) -> None:
        # 201 equal decisions; the last in store order is the only reported-in-KEV one,
        # so it is the authoritative top item.
        self.decisions = [decision(number) for number in range(1, 202)] + [decision(500, site=OTHER)]
        self.kev = Kev(listed={cve(201)})

    def test_ordering_is_global_before_any_limit_and_counts_are_exact(self) -> None:
        source = reader(self.decisions, kev=self.kev)
        items = source.site_exposures(SITE, as_of=NOW)
        self.assertEqual(len(items), 201)
        self.assertEqual(items[0]["finding_id"], fid(201))
        self.assertEqual(items[0]["priority_rank"], 1)
        self.assertEqual([item["priority_rank"] for item in items], list(range(1, 202)))
        self.assertNotIn(fid(500), {item["finding_id"] for item in items})
        first = source.site_listing(SITE, limit=50, offset=0, as_of=NOW)
        self.assertEqual(first["items"][0]["finding_id"], fid(201))
        self.assertEqual((first["total"], first["truncated"], first["ordering_complete"]), (201, True, True))
        last = source.site_listing(SITE, limit=50, offset=200, as_of=NOW)
        self.assertEqual(len(last["items"]), 1)
        self.assertFalse(last["truncated"])

    def test_exact_finding_is_independent_of_list_position(self) -> None:
        source = reader(self.decisions, kev=self.kev)
        item = source.finding_exposure(SITE, fid(201), as_of=NOW)
        self.assertIsNotNone(item)
        self.assertEqual(item["priority_rank"], 1)
        self.assertIsNone(source.finding_exposure(OTHER, fid(201), as_of=NOW))
        self.assertIsNone(source.finding_exposure(SITE, fid(500), as_of=NOW))

    def test_beyond_the_processing_cap_completeness_is_reported_not_implied(self) -> None:
        source = reader(self.decisions, kev=self.kev, max_eligible=100)
        listing = source.site_listing(SITE, limit=200, offset=0, as_of=NOW)
        self.assertFalse(listing["ordering_complete"])
        self.assertTrue(all(item["priority_rank"] is None for item in listing["items"]))
        self.assertLessEqual(len(listing["items"]), 100)
        # An exact finding outside the processed set is still read, without a global rank.
        outside = source.finding_exposure(SITE, fid(201), as_of=NOW)
        self.assertIsNotNone(outside)
        self.assertIsNone(outside["priority_rank"])
        self.assertFalse(outside["ranking"]["complete"])
        self.assertEqual(outside["exploitation"]["active"]["state"], "reported-in-kev")


class EvidenceLinkageTests(unittest.TestCase):
    def test_reachable_service_beyond_the_per_asset_cap_prevents_a_negative_claim(self) -> None:
        services = {f"tcp/{10_000 + index}": "not-reachable" for index in range(64)}
        services["tcp/9443"] = "internet-reachable"  # sorts after the first 64 keys
        source = reader([decision(1)], exposure=Exposure({(SITE, "asset-1"): services}))
        item = source.finding_exposure(SITE, fid(1), as_of=NOW)
        self.assertNotEqual(item["exposure"]["asset_exposure"], "not-reachable")
        self.assertEqual(item["exposure"]["asset_exposure"], "unknown")
        self.assertFalse(item["exposure"]["services_complete"])
        self.assertIn("ASSET_EXPOSURE_EVIDENCE_PARTIAL", item["unknowns"])

    def test_match_beyond_the_page_cap_is_linked_exactly(self) -> None:
        matches = Matches([match(1)], filler={"asset-1": 2_400})
        item = reader([decision(1)], matches=matches).finding_exposure(SITE, fid(1), as_of=NOW)
        self.assertEqual(item["applicability"]["match_id"], mid(1))
        self.assertEqual(item["applicability"]["match_status"], "affected")


class TemporalBoundaryTests(unittest.TestCase):
    def test_historical_snapshot_with_newer_inputs_is_rejected(self) -> None:
        unsupported = getattr(service, "HistoricalSnapshotUnsupported", None)
        self.assertIsNotNone(unsupported, "historical snapshots must be explicitly unsupported")
        kev = Kev()
        source = reader([decision(1)], kev=kev)
        with self.assertRaises(unsupported):
            source.site_exposures(SITE, as_of=NOW - timedelta(hours=2))
        with self.assertRaises(unsupported):
            source.finding_exposure(SITE, fid(1), as_of=NOW - timedelta(hours=2))
        item = source.finding_exposure(SITE, fid(1), as_of=NOW)
        self.assertEqual(item["temporal"]["conflicts"], [])
        # KEV freshness is judged at the cutoff, not at read time.
        self.assertEqual(kev.status_now[-1], NOW)


if __name__ == "__main__":
    unittest.main()
