"""Read the authoritative records behind critical exposure decisions.

Every read is bounded to one site that the caller has already authorized; the
site is applied in each query, not only to the output.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from .critical_exposure import VULNERABILITY_FINDING_RULES, project_exposure, rank_exposures
from .database import list_control_tower_assets


MAX_ITEMS = 200
MAX_SERVICES_PER_ASSET = 64


class CriticalExposureReader:
    def __init__(
        self,
        *,
        decision_store: Any,
        finding_store: Any,
        vulnerability_store: Any,
        exposure_store: Any,
        kev_store: Any,
        list_assets: Callable[..., list[dict[str, Any]]] = list_control_tower_assets,
    ) -> None:
        self._decisions = decision_store
        self._findings = finding_store
        self._matches = vulnerability_store
        self._exposure = exposure_store
        self._kev = kev_store
        self._list_assets = list_assets

    def _current_decisions(self, site_id: str) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        offset = 0
        while len(items) < MAX_ITEMS:
            page = self._decisions.list_decisions(
                site_id=site_id, decision_state="current", limit=200, offset=offset, authorized_sites=(site_id,)
            )
            items.extend(
                item
                for item in page["items"]
                if item.get("site_id") == site_id
                and item.get("finding_rule_id") in VULNERABILITY_FINDING_RULES
                and not item.get("prioritization_excluded")
            )
            if not page.get("truncated"):
                break
            offset += 200
        return items[:MAX_ITEMS]

    def _asset_matches(self, site_id: str, asset_id: str) -> dict[str, dict[str, Any]]:
        matches: dict[str, dict[str, Any]] = {}
        offset = 0
        while True:
            page = self._matches.list_matches(
                site_id=site_id, asset_id=asset_id, limit=200, offset=offset, authorized_sites=(site_id,)
            )
            for item in page["items"]:
                if item.get("site_id") == site_id and item.get("match_id"):
                    matches[str(item["match_id"])] = item
            if not page.get("truncated") or offset >= 2_000:
                return matches
            offset += 200

    def _service_exposures(self, site_id: str, asset_id: str, as_of: Any) -> list[dict[str, Any]]:
        values = []
        for service_key in self._exposure.asset_service_keys(
            site_id, asset_id=asset_id, limit=MAX_SERVICES_PER_ASSET
        ):
            protocol, _, port = service_key.partition("/")
            result = self._exposure.service_exposure(
                site_id, asset_id=asset_id, protocol=protocol, port=int(port), as_of=as_of
            )
            if result is not None:
                values.append(result)
        return values

    def _project(
        self, site_id: str, decisions: list[Mapping[str, Any]], as_of: datetime
    ) -> list[dict[str, Any]]:
        if not decisions:
            return []
        finding_ids = {str(item["finding_id"]) for item in decisions}
        findings: dict[str, dict[str, Any]] = {}
        for finding_id in sorted(finding_ids):
            finding = self._findings.get_finding(finding_id)
            if finding is not None and finding.get("site_id") == site_id:
                findings[finding_id] = finding
        asset_ids = sorted({str(item["asset_id"]) for item in decisions if item.get("asset_id")})
        assets = {
            str(asset["asset_id"]): asset
            for asset in self._list_assets(site_id=site_id, authorized_sites=(site_id,), asset_ids=asset_ids)
            if asset.get("site_id") == site_id
        }
        matches = {asset_id: self._asset_matches(site_id, asset_id) for asset_id in asset_ids}
        kev_status = self._kev.public_catalog_status()
        items = []
        for decision in decisions:
            finding = findings.get(str(decision["finding_id"]))
            if finding is None:
                continue
            asset_id = str(decision.get("asset_id") or "")
            match_ids = [
                str(item.get("evidence_ref"))
                for item in finding.get("evidence") or []
                if item.get("evidence_type") == "vulnerability-match"
            ]
            asset_matches = matches.get(asset_id, {})
            match = next((asset_matches[value] for value in match_ids if value in asset_matches), None)
            items.append(
                project_exposure(
                    decision=decision,
                    finding=finding,
                    match=match,
                    asset=assets.get(asset_id),
                    service_exposures=(
                        self._service_exposures(site_id, asset_id, as_of) if asset_id else []
                    ),
                    kev_status=kev_status,
                    as_of=as_of,
                )
            )
        return rank_exposures(items)

    def site_exposures(self, site_id: str, *, as_of: datetime | None = None) -> list[dict[str, Any]]:
        """Ranked critical exposure items of one site, with exposure evidence as known at ``as_of``.

        Without ``as_of`` the current second is used; an explicit cutoff makes
        the same snapshot reproducible.
        """

        cutoff = as_of or datetime.now(timezone.utc).replace(microsecond=0)
        if cutoff.tzinfo is None:
            raise ValueError("as_of must include a timezone")
        return self._project(site_id, self._current_decisions(site_id), cutoff.astimezone(timezone.utc))

    def finding_exposure(
        self, site_id: str, finding_id: str, *, as_of: datetime | None = None
    ) -> dict[str, Any] | None:
        """The item of one finding, ranked within its site, or None."""

        ranked = self.site_exposures(site_id, as_of=as_of)
        return next((item for item in ranked if item["finding_id"] == finding_id), None)
