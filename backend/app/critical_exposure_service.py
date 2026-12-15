"""Read the authoritative records behind critical exposure decisions.

Every read is bounded to one site that the caller has already authorized; the
site is applied in each query, not only to the output. All eligible decisions
of the site, up to a fixed processing cap, are projected and ranked before any
page is cut, so a page never hides a higher-ranked item. Beyond the cap the
ranking is reported incomplete instead of being implied.

Reported exploitation comes from one catalog-only membership read per
projection, so every item names the same catalog revision and no site's
priority factors are read. Advisory-derived evidence is bound to the revision
each match evaluated: the match read carries its evaluation record, and the
advisory entries read afterwards are used only when they still carry that
revision's checksum, so a replacement or a rotation between the two reads is
reported pending reevaluation instead of being combined. Cutoffs in the future are refused; an explicit
cutoff is refused when any input was recorded after it or its time cannot be
established.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from .critical_exposure import (
    VULNERABILITY_FINDING_RULES,
    bind_advisory_evidence,
    permitted_cve_aliases,
    project_exposure,
    rank_exposures,
    select_declared_criteria,
)
from .database import list_control_tower_assets


MAX_ELIGIBLE = 1_000
MAX_SERVICES_PER_ASSET = 64
_DECISION_PAGE = 200
_MAX_DECISION_OFFSET = 10_000
_MATCH_CHUNK = 200
# The asset store reads at most 500 requested IDs per call.
_ASSET_BATCH = 500
_ADVISORY_CHUNK = 200
_ADVISORY_ROWS = 20_000


class HistoricalSnapshotUnsupported(Exception):
    """An input without history was recorded after the cutoff, or its time cannot be established."""

    def __init__(self, conflicts: list[str]) -> None:
        super().__init__("historical snapshot unsupported: " + ", ".join(conflicts))
        self.conflicts = conflicts


def eligible(decision: Mapping[str, Any] | None, site_id: str) -> bool:
    return (
        decision is not None
        and decision.get("site_id") == site_id
        and decision.get("decision_state", "current") == "current"
        and decision.get("finding_rule_id") in VULNERABILITY_FINDING_RULES
        and not decision.get("prioritization_excluded")
    )


class CriticalExposureReader:
    def __init__(
        self,
        *,
        decision_store: Any,
        finding_store: Any,
        vulnerability_store: Any,
        exposure_store: Any,
        kev_store: Any,
        advisory_store: Any,
        adjustments: Callable | None = None,
        list_assets: Callable[..., list[dict[str, Any]]] = list_control_tower_assets,
        max_eligible: int = MAX_ELIGIBLE,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self._decisions = decision_store
        self._findings = finding_store
        self._matches = vulnerability_store
        self._exposure = exposure_store
        self._kev = kev_store
        self._advisories = advisory_store
        self._adjustments = adjustments
        self._list_assets = list_assets
        self._max_eligible = max_eligible
        self._clock = clock

    def _cutoff(self, as_of: datetime | None) -> tuple[datetime, bool]:
        """The cutoff and whether it was explicit; checked before any read, so an empty site refuses too."""

        now = self._clock().astimezone(timezone.utc)
        if as_of is None:
            return now, False
        if as_of.tzinfo is None:
            raise ValueError("as_of must include a timezone")
        cutoff = as_of.astimezone(timezone.utc)
        if cutoff > now:
            raise ValueError("as_of must not be in the future")
        return cutoff, True

    def _eligible_decisions(self, site_id: str) -> tuple[list[dict[str, Any]], bool]:
        """Eligible current decisions of the site and whether that is all of them."""

        items: list[dict[str, Any]] = []
        offset = 0
        while True:
            page = self._decisions.list_decisions(
                site_id=site_id, decision_state="current", limit=_DECISION_PAGE, offset=offset,
                authorized_sites=(site_id,),
            )
            items.extend(item for item in page["items"] if eligible(item, site_id))
            if len(items) > self._max_eligible:
                return items[: self._max_eligible], False
            if not page.get("truncated"):
                return items, True
            offset += _DECISION_PAGE
            if offset > _MAX_DECISION_OFFSET:
                return items, False

    def _linked_matches(self, site_id: str, match_ids: set[str]) -> dict[str, dict[str, Any]]:
        """The exact matches the findings cite, without listing an asset's matches."""

        matches: dict[str, dict[str, Any]] = {}
        ordered = sorted(match_ids)
        for start in range(0, len(ordered), _MATCH_CHUNK):
            page = self._matches.list_matches(
                site_id=site_id, match_ids=ordered[start : start + _MATCH_CHUNK], limit=_MATCH_CHUNK,
                offset=0, authorized_sites=(site_id,),
            )
            for item in page["items"]:
                if item.get("site_id") == site_id and item.get("match_id") in match_ids:
                    matches[str(item["match_id"])] = item
        return matches

    def _assets(self, site_id: str, asset_ids: list[str]) -> dict[str, dict[str, Any]]:
        """Every requested asset of the site, read in batches within the store limit."""

        assets: dict[str, dict[str, Any]] = {}
        for start in range(0, len(asset_ids), _ASSET_BATCH):
            for asset in self._list_assets(
                site_id=site_id, authorized_sites=(site_id,), asset_ids=asset_ids[start : start + _ASSET_BATCH]
            ):
                if asset.get("site_id") == site_id:
                    assets[str(asset["asset_id"])] = asset
        return assets

    def _advisory_rows(self, matches: dict[str, dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
        """Every affected entry of each linked match's advisory, by advisory ID.

        Advisory records are global reference data, not site data. An advisory
        that cannot be read has no entries, and the projection reports its
        criteria unavailable.
        """

        advisory_ids = sorted({str(item["advisory_id"]) for item in matches.values() if item.get("advisory_id")})
        rows: dict[str, list[dict[str, Any]]] = {}
        for start in range(0, len(advisory_ids), _ADVISORY_CHUNK):
            for row in self._advisories.list_advisories_for_matching(
                advisory_ids=advisory_ids[start : start + _ADVISORY_CHUNK], limit=_ADVISORY_ROWS
            ):
                rows.setdefault(str(row.get("advisory_id") or ""), []).append(row)
        return rows

    def _service_exposures(self, site_id: str, asset_id: str, as_of: datetime) -> tuple[list[dict[str, Any]], bool]:
        """Up to the per-asset cap of service results, and whether that is every service."""

        keys = self._exposure.asset_service_keys(site_id, asset_id=asset_id, limit=MAX_SERVICES_PER_ASSET + 1)
        complete = len(keys) <= MAX_SERVICES_PER_ASSET
        values = []
        for service_key in keys[:MAX_SERVICES_PER_ASSET]:
            protocol, _, port = service_key.partition("/")
            result = self._exposure.service_exposure(
                site_id, asset_id=asset_id, protocol=protocol, port=int(port), as_of=as_of
            )
            if result is not None:
                values.append(result)
        return values, complete

    def _project(
        self, site_id: str, decisions: list[Mapping[str, Any]], as_of: datetime, *, explicit: bool, complete: bool,
        detail_id: str | None = None,
    ) -> list[dict[str, Any]]:
        if not decisions:
            return []
        findings: dict[str, dict[str, Any]] = {}
        for finding_id in sorted({str(item["finding_id"]) for item in decisions}):
            finding = self._findings.get_finding(finding_id)
            if finding is not None and finding.get("site_id") == site_id:
                findings[finding_id] = finding

        def linked(finding: Mapping[str, Any]) -> list[str]:
            return [
                str(item.get("evidence_ref"))
                for item in finding.get("evidence") or []
                if item.get("evidence_type") == "vulnerability-match" and item.get("evidence_ref")
            ]

        matches = self._linked_matches(site_id, {value for finding in findings.values() for value in linked(finding)})
        adjustments = self._adjustments(site_id, matches, as_of) if self._adjustments and not explicit else {}
        advisory_rows = self._advisory_rows(matches)
        # Each match's advisory evidence, verified against the revision it evaluated.
        evidence = {
            match_id: bind_advisory_evidence(match, advisory_rows.get(str(match.get("advisory_id") or ""), []))
            for match_id, match in matches.items()
        }
        asset_ids = sorted({str(item["asset_id"]) for item in decisions if item.get("asset_id")})
        assets = self._assets(site_id, asset_ids)
        services = {asset_id: self._service_exposures(site_id, asset_id, as_of) for asset_id in asset_ids}

        # One read: catalog revision, freshness at the cutoff, activation time
        # and membership of every permitted alias of every verified revision.
        aliases = sorted({alias for item in evidence.values() if item["state"] == "verified"
                          for alias in permitted_cve_aliases(item)})
        membership = self._kev.catalog_membership(aliases, now=as_of)
        kev_catalog = {key: membership.get(key) for key in ("freshness", "active_catalog", "activated_at")}
        checked = membership.get("records") or {}

        items = []
        for decision in decisions:
            finding = findings.get(str(decision["finding_id"]))
            if finding is None:
                continue
            asset_id = str(decision.get("asset_id") or "")
            match = next((matches[value] for value in linked(finding) if value in matches), None)
            bound = evidence.get(str(match["match_id"])) if match is not None else None
            bound = bound or bind_advisory_evidence(None, [])
            basis = match.get("component_identity") if match is not None else None
            records: dict[str, Any] | None = None
            if kev_catalog.get("active_catalog") and bound["state"] == "verified":
                records = {alias: checked[alias] for alias in permitted_cve_aliases(bound) if alias in checked}
            asset_services, services_complete = services.get(asset_id, ([], True))
            item = project_exposure(
                decision=decision,
                finding=finding,
                match=match,
                asset=assets.get(asset_id),
                service_exposures=asset_services,
                services_complete=services_complete,
                kev_catalog=kev_catalog,
                kev_records=records,
                as_of=as_of,
                declared_criteria=select_declared_criteria(basis, bound["rows"]),
                advisory_evidence=bound,
                identity_basis=basis,
            )
            if (
                detail_id == str(decision["finding_id"]) and not explicit
                and match is not None and asset_id and match.get("asset_id") == finding.get("asset_id") == asset_id
                and match.get("advisory_evidence_state") == bound["state"] == "verified"
            ):
                from .nvd_snapshot import supplement

                # Only the checksum-bound advisory revision may nominate a CVE.
                verified = dict(
                    match, aliases=bound["aliases"], source_record_id=bound["rows"][0].get("source_record_id")
                )
                evidence_row = supplement(self._matches, site_id, verified, as_of)
                if evidence_row is not None:
                    item["applicability"]["nvd_configuration"] = evidence_row
            if self._adjustments and not explicit and match is not None and match.get("match_status") == "affected":
                view = None
                if (asset_id and match.get("asset_id") == finding.get("asset_id") == asset_id
                        and bound["state"] == "verified" and len(linked(finding)) == 1):
                    view = adjustments.get(match["match_id"])
                item["applicability"]["exclusion"] = view or {"outcome": "unknown"}
            temporal = item["temporal"]
            if explicit and (temporal["conflicts"] or temporal["unverifiable"]):
                raise HistoricalSnapshotUnsupported(
                    temporal["conflicts"] + [f"{name}:unverifiable" for name in temporal["unverifiable"]]
                )
            items.append(item)
        return rank_exposures(items, complete=complete)

    def site_exposures(self, site_id: str, *, as_of: datetime | None = None) -> list[dict[str, Any]]:
        """Every eligible item of one site (up to the cap), in authoritative order.

        Without ``as_of`` the current time is used. A future cutoff raises
        ``ValueError``. An explicit cutoff is reproducible while no input
        without history changes; once one was recorded after it, or when an
        input's time cannot be established, ``HistoricalSnapshotUnsupported``
        is raised.
        """

        cutoff, explicit = self._cutoff(as_of)
        decisions, complete = self._eligible_decisions(site_id)
        return self._project(site_id, decisions, cutoff, explicit=explicit, complete=complete)

    def site_listing(
        self, site_id: str, *, limit: int, offset: int = 0, as_of: datetime | None = None
    ) -> dict[str, Any]:
        """One page of the ranked site items; the page is cut after ordering."""

        cutoff, explicit = self._cutoff(as_of)
        decisions, complete = self._eligible_decisions(site_id)
        ranked = self._project(site_id, decisions, cutoff, explicit=explicit, complete=complete)
        page = ranked[offset : offset + limit]
        return {
            "as_of": cutoff,
            "items": page,
            "total": len(ranked),
            "offset": offset,
            "truncated": offset + len(page) < len(ranked),
            "ordering_complete": complete,
            "processing_cap": self._max_eligible,
        }

    def finding_exposure(
        self, site_id: str, finding_id: str, *, as_of: datetime | None = None
    ) -> dict[str, Any] | None:
        """The item of one eligible finding of the site, or None.

        The finding is read by its ID, so its list position never hides it. It
        carries a global rank only when the site's ranking is complete.
        """

        cutoff, explicit = self._cutoff(as_of)
        decision = self._decisions.get_decision(finding_id)
        if not eligible(decision, site_id):
            return None
        decisions, complete = self._eligible_decisions(site_id)
        if complete:
            ranked = self._project(site_id, decisions, cutoff, explicit=explicit, complete=True, detail_id=finding_id)
            return next((item for item in ranked if item["finding_id"] == finding_id), None)
        items = self._project(site_id, [decision], cutoff, explicit=explicit, complete=False, detail_id=finding_id)
        return items[0] if items else None
