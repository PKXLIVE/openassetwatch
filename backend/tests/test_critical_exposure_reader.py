"""Completeness, ordering, isolation and time boundaries of the critical exposure reader.

The stores are in-memory stand-ins with the same site-scoped call shapes as the
SQL stores, so the reader's own paging, limits and linkage are exercised.
"""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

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
        "affected_id": "aff_" + f"{number:032x}",
        "aliases": [cve(number)],
        "evidence_ids": [],
        "evaluated_at": NOW - timedelta(hours=1),
    }
    value.update(updates)
    # The store reads the latest evaluation record with the match; by default it
    # is the record of this outcome, for the reviewed Git identity.
    value.setdefault("evaluated_advisory_checksum", value["advisory_checksum"])
    value.setdefault("evaluated_status", value["match_status"])
    value.setdefault("evaluated_version", value["installed_version"])
    value.setdefault("evaluation_recorded_at", value["evaluated_at"])
    value.setdefault("component_identity", dict(BASIS))
    return value


BASIS = {
    "ecosystem": "generic",
    "canonical_identifier": None,
    "normalized_name": "git",
    "vendor": "the git development community",
    "architecture": "amd64",
    "asset_platform": "windows",
    "mapping": {
        "state": "reviewed",
        "reviewed_product": {"vendor": "git-scm", "product": "git", "mapping_ref": "pmap-git-for-windows@r1"},
        "candidate_products": [],
        "catalog_version": "controlled-r1",
    },
}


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
    """Catalog-only membership; any per-CVE record read (which joins site factors) fails the test."""

    def __init__(self, listed=(), *, revisions=None):
        self.revisions = list(revisions or [("2026.12.01", NOW - timedelta(days=1), set(listed))])
        self.calls = []

    def catalog_membership(self, cve_ids, *, now):
        version, activated_at, listed = self.revisions[min(len(self.calls), len(self.revisions) - 1)]
        self.calls.append((tuple(cve_ids), now))
        return {
            "freshness": "fresh",
            "active_catalog": {"catalog_version": version, "catalog_date_released": NOW - timedelta(days=4)},
            "activated_at": activated_at,
            "records": {
                value: ({"kev_record_id": "kev_" + value[-5:].rjust(32, "0"), "cve_id": value} if value in listed else None)
                for value in cve_ids
            },
        }

    def get_record(self, cve_id):  # pragma: no cover - must never be called
        raise AssertionError("per-CVE KEV reads count factors across sites")

    def public_catalog_status(self, *, now=None):  # pragma: no cover - must never be called
        raise AssertionError("catalog status must come from the same read as membership")


class Assets:
    """The asset listing with the SQL store's limit of 500 requested IDs."""

    def __init__(self, overrides=None, missing=()):
        self.overrides = overrides or {}
        self.missing = set(missing)
        self.requested = []

    def __call__(self, *, site_id, authorized_sites, asset_ids):
        self.requested.append(len(asset_ids))
        bounded = list(dict.fromkeys(asset_ids))[:500]
        return [
            {"asset_id": asset_id, "site_id": site_id, "metadata": {}, "platform": "windows",
             "last_seen_at": NOW - timedelta(hours=2), "updated_at": NOW - timedelta(hours=2),
             **self.overrides.get(asset_id, {})}
            for asset_id in bounded
            if asset_id not in self.missing
        ]


class Advisories:
    """Advisory rows; ``extra`` adds affected entries for other products or platforms to every advisory."""

    def __init__(self, missing=(), extra=(), aliases=None):
        self.missing = set(missing)
        self.extra = list(extra)
        self.aliases = dict(aliases or {})

    def list_advisories_for_matching(self, *, advisory_ids, limit):
        rows = []
        for value in advisory_ids:
            if value in self.missing:
                continue
            base = {"advisory_id": value, "affected_id": "aff_" + value[4:], "ecosystem": "generic",
                    "vendor": "git-scm", "name": "git", "normalized_name": "git", "canonical_identifier": None,
                    "architectures": [], "platforms": ["windows"], "exact_versions": [],
                    "fixed_versions": ["2.49.1"],
                    "ranges": [{"introduced": "2.0.0", "introduced_inclusive": True, "fixed": "2.49.1",
                                "fixed_inclusive": False}],
                    "checksum": "c" * 64, "current": True, "aliases": self.aliases.get(value, [cve(int(value[4:], 16))]),
                    "cvss": None, "modified_at": NOW - timedelta(days=3)}
            rows.append(base)
            rows.extend({**base, **updates, "affected_id": f"aff_extra_{index}_" + value[4:]}
                        for index, updates in enumerate(self.extra))
        return rows[:limit]


def reader(decisions, *, matches=None, exposure=None, kev=None, assets=None, advisories=None, **options):
    options.setdefault("clock", lambda: NOW + timedelta(minutes=1))
    return CriticalExposureReader(
        decision_store=Decisions(decisions),
        finding_store=Findings(decisions),
        vulnerability_store=matches or Matches([match(item["finding_id"] and int(item["finding_id"][4:], 16),
                                                      site=item["site_id"]) for item in decisions]),
        exposure_store=exposure or Exposure(),
        kev_store=kev or Kev(),
        advisory_store=advisories or Advisories(),
        list_assets=assets or Assets(),
        **options,
    )


class OrderingAndCompletenessTests(unittest.TestCase):
    def test_nvd_current_detail_reads_only_requested_verified_finding(self):
        rows = [match(i, advisory_evidence_state="verified", aliases=[cve(99)], source_record_id=cve(98))
                for i in (1, 2)]
        source = reader([decision(1), decision(2)], matches=Matches(rows))
        with patch("app.nvd_snapshot.supplement", return_value={"configuration": "unknown"}) as read:
            source.site_listing(SITE, limit=2)
            source.finding_exposure(SITE, fid(1), as_of=NOW)
            read.assert_not_called()
            for i in (1, 2):
                detail = source.finding_exposure(SITE, fid(i))
                read.assert_called_once()
                store, site, verified, _ = read.call_args.args
                self.assertIs(store, source._matches)
                self.assertEqual((site, verified["match_id"]), (SITE, mid(i)))
                self.assertEqual(verified["aliases"], [cve(i)])
                self.assertIsNone(verified.get("source_record_id"))
                self.assertEqual(rows[i-1]["aliases"], [cve(99)])
                self.assertEqual(detail["applicability"]["nvd_configuration"], read.return_value)
                read.reset_mock()
            rows[0]["advisory_evidence_state"] = "pending-reevaluation"
            rows[1]["asset_id"] = "different-asset"
            for i in (1, 2):
                self.assertNotIn("nvd_configuration", source.finding_exposure(SITE, fid(i))["applicability"])
            read.assert_not_called()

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
        self.assertEqual(kev.calls[-1][1], NOW)

    def test_future_cutoffs_are_rejected_even_on_empty_sites(self) -> None:
        source = reader([decision(1)])
        for site in (SITE, "site-empty"):
            with self.subTest(site=site):
                with self.assertRaises(ValueError):
                    source.site_listing(site, limit=10, as_of=NOW + timedelta(hours=1))
                with self.assertRaises(ValueError):
                    source.site_exposures(site, as_of=NOW + timedelta(hours=1))
        with self.assertRaises(ValueError):
            source.finding_exposure(SITE, fid(1), as_of=NOW + timedelta(hours=1))

    def test_unverifiable_inputs_fail_conservatively_at_an_explicit_cutoff(self) -> None:
        unsupported = service.HistoricalSnapshotUnsupported
        cases = {
            "decision without evaluation time": dict(decisions=[decision(1, evaluated_at=None)]),
            "match without evaluation time": dict(
                decisions=[decision(1)], matches=Matches([match(1, evaluated_at=None)])
            ),
            "asset not readable": dict(decisions=[decision(1)], assets=Assets(missing={"asset-1"})),
            "asset without observation time": dict(
                decisions=[decision(1)], assets=Assets({"asset-1": {"last_seen_at": None}})
            ),
            "asset without server receipt time": dict(
                decisions=[decision(1)], assets=Assets({"asset-1": {"updated_at": None}})
            ),
            "catalog without activation time": dict(
                decisions=[decision(1)], kev=Kev(revisions=[("2026.12.01", None, set())])
            ),
        }
        for name, case in cases.items():
            with self.subTest(case=name):
                decisions = case.pop("decisions")
                with self.assertRaises(unsupported):
                    reader(decisions, **case).finding_exposure(SITE, fid(1), as_of=NOW)
                # Without an explicit cutoff the current view stays available and honest.
                self.assertIsNotNone(reader(decisions, **case).finding_exposure(SITE, fid(1)))


class KevMembershipTests(unittest.TestCase):
    def test_one_catalog_only_membership_read_of_own_site_aliases(self) -> None:
        kev = Kev(listed={cve(2)})
        items = reader([decision(1), decision(2), decision(500, site=OTHER)], kev=kev).site_exposures(SITE, as_of=NOW)
        self.assertEqual(len(kev.calls), 1)
        self.assertEqual(set(kev.calls[0][0]), {cve(1), cve(2)})
        states = {item["finding_id"]: item["exploitation"]["active"]["state"] for item in items}
        self.assertEqual(states, {fid(1): "not-in-current-kev", fid(2): "reported-in-kev"})

    def test_catalog_rotation_never_mixes_revisions(self) -> None:
        older = NOW - timedelta(days=3)
        newer = NOW - timedelta(days=1)
        kev = Kev(revisions=[("2026.11.28", older, {cve(1)}), ("2026.12.01", newer, set())])
        items = reader([decision(1), decision(2)], kev=kev).site_exposures(SITE, as_of=NOW)
        self.assertEqual(len(kev.calls), 1)
        for item in items:
            exploitation = item["temporal"]["inputs"]["exploitation"]
            self.assertEqual((exploitation["version"], exploitation["recorded_at"]), ("2026.11.28", older))
            self.assertEqual(item["exploitation"]["active"]["catalog_version"], "2026.11.28")
        # The next read sees only the rotated catalog.
        rotated = reader([decision(1)], kev=kev).finding_exposure(SITE, fid(1), as_of=NOW)
        self.assertEqual(rotated["exploitation"]["active"]["state"], "not-in-current-kev")
        self.assertEqual(rotated["temporal"]["inputs"]["exploitation"]["recorded_at"], newer)

    def test_advisory_listed_only_under_alias_17_of_32(self) -> None:
        aliases = [f"CVE-2099-{number:05d}" for number in range(100, 132)]
        kev = Kev(listed={aliases[16]})
        # The aliases are those of the advisory revision the match evaluated.
        advisories = Advisories(aliases={"adv_" + f"{1:032x}": aliases})
        source = reader([decision(1)], matches=Matches([match(1, aliases=aliases)]), kev=kev,
                        advisories=advisories)
        item = source.finding_exposure(SITE, fid(1), as_of=NOW)
        self.assertEqual(item["exploitation"]["active"]["state"], "reported-in-kev")
        self.assertEqual(set(kev.calls[0][0]), set(aliases))

    def test_kev_linkage_uses_only_the_verified_revisions_aliases(self) -> None:
        # The match listing joined another revision's aliases (the advisory was
        # replaced and then restored between the two reads); the advisory rows
        # read afterwards are the evaluated revision again and are verified.
        kev = Kev(listed={cve(1), cve(999)})
        source = reader([decision(1)], matches=Matches([match(1, aliases=[cve(999)])]), kev=kev)
        item = source.finding_exposure(SITE, fid(1), as_of=NOW)
        self.assertEqual(item["applicability"]["advisory"]["evidence_state"], "verified")
        self.assertEqual(item["exploitation"]["active"]["state"], "reported-in-kev")
        self.assertEqual(item["exploitation"]["active"]["checked_aliases"], [cve(1)])
        self.assertEqual(set(kev.calls[0][0]), {cve(1)})


class AssetBatchTests(unittest.TestCase):
    def test_asset_501_keeps_controls_and_historical_checks(self) -> None:
        decisions = [decision(number, asset_id=f"asset-{number:04d}") for number in range(1, 502)]
        target = "asset-0501"
        assets = Assets({target: {"metadata": {"endpoint_security": False}}})
        items = reader(decisions, assets=assets).site_exposures(SITE, as_of=NOW)
        by_asset = {item["asset_id"]: item for item in items}
        self.assertEqual(by_asset[target]["controls"]["configured"], "reported-gap")
        self.assertTrue(all(count <= 500 for count in assets.requested))
        newer = Assets({target: {"last_seen_at": NOW - timedelta(minutes=10)}})
        with self.assertRaises(service.HistoricalSnapshotUnsupported):
            reader(decisions, assets=newer).site_exposures(SITE, as_of=NOW - timedelta(minutes=30))


class LateReceivedAssetStateTests(unittest.TestCase):
    def test_asset_state_received_after_the_cutoff_is_rejected_whatever_its_observation_time(self) -> None:
        # Observed before the cutoff, but the server only received it afterwards.
        late = Assets({"asset-1": {"metadata": {"endpoint_security": False},
                                   "last_seen_at": NOW - timedelta(hours=2),
                                   "updated_at": NOW - timedelta(minutes=10)}})
        cutoff = NOW - timedelta(minutes=30)
        source = reader([decision(1)], assets=late)
        with self.assertRaises(service.HistoricalSnapshotUnsupported):
            source.finding_exposure(SITE, fid(1), as_of=cutoff)
        with self.assertRaises(service.HistoricalSnapshotUnsupported):
            source.site_exposures(SITE, as_of=cutoff)
        controls = source.finding_exposure(SITE, fid(1), as_of=NOW)["temporal"]["inputs"]["controls"]
        self.assertEqual(controls["recorded_at"], NOW - timedelta(minutes=10))
        self.assertEqual(controls["observed_at"], NOW - timedelta(hours=2))
        self.assertEqual(controls["received_at"], NOW - timedelta(minutes=10))


class DeclaredCriteriaTests(unittest.TestCase):
    def test_criteria_selection_does_not_use_the_winning_affected_id(self) -> None:
        other_platform = {"platforms": ["linux"], "fixed_versions": ["2.48.9"]}
        other_product = {"vendor": "other-vendor", "normalized_name": "git-helper", "fixed_versions": ["9.9.9"]}
        advisories = Advisories(extra=[other_platform, other_product])
        for winner in ("aff_" + f"{1:032x}", "aff_extra_0_" + f"{1:032x}", "aff_extra_1_" + f"{1:032x}"):
            with self.subTest(winner=winner):
                matches = Matches([match(1, affected_id=winner)])
                item = reader([decision(1)], matches=matches, advisories=advisories).finding_exposure(
                    SITE, fid(1), as_of=NOW)
                criteria = item["applicability"]["declared_criteria"]
                self.assertEqual(criteria["state"], "declared")
                self.assertEqual(criteria["fixed_versions"], ["2.49.1"])

    def test_two_eligible_entries_are_withheld_as_ambiguous(self) -> None:
        advisories = Advisories(extra=[{"fixed_versions": ["2.49.2"]}])
        item = reader([decision(1)], advisories=advisories).finding_exposure(SITE, fid(1), as_of=NOW)
        self.assertEqual(item["applicability"]["declared_criteria"]["state"], "ambiguous")
        self.assertEqual(item["applicability"]["declared_criteria"]["fixed_versions"], [])
        self.assertIn("ADVISORY_CRITERIA_SELECTION_AMBIGUOUS", item["unknowns"])

    def test_declared_criteria_are_read_for_the_matched_affected_entry(self) -> None:
        item = reader([decision(1)]).finding_exposure(SITE, fid(1), as_of=NOW)
        criteria = item["applicability"]["declared_criteria"]
        self.assertEqual(criteria["state"], "declared")
        self.assertEqual(criteria["fixed_versions"], ["2.49.1"])
        missing = reader([decision(1)], advisories=Advisories(missing={"adv_" + f"{1:032x}"}))
        current = missing.finding_exposure(SITE, fid(1))
        self.assertEqual(current["applicability"]["declared_criteria"]["state"], "unavailable")
        self.assertEqual(current["applicability"]["advisory"]["evidence_state"], "unavailable")
        self.assertIn("ADVISORY_REVISION_EVIDENCE_UNAVAILABLE", current["unknowns"])
        # Without the evaluated revision an explicit cutoff cannot be verified.
        with self.assertRaises(service.HistoricalSnapshotUnsupported):
            missing.finding_exposure(SITE, fid(1), as_of=NOW)


if __name__ == "__main__":
    unittest.main()
