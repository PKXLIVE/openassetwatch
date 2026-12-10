"""Application service for deterministic finding and risk evaluations."""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from typing import Any, Sequence

from .decision_store import DecisionReconcileResult, SqlDecisionStore
from .evaluation_limits import EvaluationLimitExceeded
from .finding_store import InMemoryFindingStore, ReconcileResult, SqlFindingStore
from .findings import RULESET_VERSION, EvaluationSnapshot, FindingsConfig, _dedupe_key, evaluate_rules
from .risk import RiskConfig, calculate_risk
from .verification_store import SqlVerificationStore, VerificationReconcileResult


LOGGER = logging.getLogger(__name__)
MAX_EVALUATION_ASSETS = 50_000
MAX_EVALUATION_SITES = 10_000
MAX_EVALUATION_SENSORS = 20_000
VULNERABILITY_RULE_IDS = ("vulnerable-component", "component-version-unavailable", "advisory-identity-uncertain")
COMPONENT_VULNERABILITY_RULE_IDS = ("component-version-unavailable", "advisory-identity-uncertain")


def _restrict_to_matches(
    snapshot: EvaluationSnapshot,
    *,
    site_id: str,
    assets: Sequence[dict[str, Any]],
    match_ids: Sequence[str],
) -> EvaluationSnapshot:
    """Keep only the findings of the given pairs and of their components.

    A targeted vulnerability run decides some pairs; it opens, updates or
    resolves only their findings (and the component findings that depend on
    them). Every other finding stays exactly as it is.
    """

    scoped = {str(value) for value in match_ids}
    component_ids = {
        str(match.get("component_id"))
        for asset in assets
        if str(asset.get("site_id") or "") == site_id
        for match in (asset.get("vulnerability_matches") or [])
        if isinstance(match, dict) and str(match.get("match_id")) in scoped and match.get("component_id")
    }
    allowed = {_dedupe_key("vulnerable-component", "asset", site_id, match_id) for match_id in scoped} | {
        _dedupe_key(rule_id, "asset", site_id, component_id)
        for rule_id in COMPONENT_VULNERABILITY_RULE_IDS
        for component_id in component_ids
    }
    return replace(
        snapshot,
        candidates=tuple(candidate for candidate in snapshot.candidates if candidate.dedupe_key in allowed),
        resolution_eligible=frozenset(),
        resolution_eligible_dedupe_keys=frozenset(snapshot.resolution_eligible_dedupe_keys & allowed),
    )


@dataclass(frozen=True)
class EvaluationResult:
    run_id: str
    trigger_type: str
    scope_site_id: str | None
    scope_asset_id: str | None
    scope_sensor_id: str | None
    ruleset_version: str
    evaluated_rule_ids: tuple[str, ...]
    candidate_count: int
    opened_count: int
    updated_count: int
    reopened_count: int
    resolved_count: int
    asset_risk_count: int
    site_risk_count: int
    data_as_of: datetime | None
    started_at: datetime
    completed_at: datetime
    decision_evaluated_count: int = 0
    decision_transition_count: int = 0
    verification_evaluated_count: int = 0
    verification_transition_count: int = 0
    # completed | incomplete | failed | not-run. Verification never fails the
    # evaluation; its outcome is reported here and in finding_verification_runs.
    verification_status: str = "not-run"
    verification_error_code: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _load_inputs(
    *,
    site_id: str | None,
    include_vulnerability_matches: bool,
    visible_units: list[str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    from .database import list_agent_enrollments, list_control_tower_assets, list_sites

    sites = list_sites(limit=MAX_EVALUATION_SITES + 1, site_id=site_id)
    sensors = list_agent_enrollments(
        limit=MAX_EVALUATION_SENSORS + 1,
        site_id=site_id,
    )
    assets = list_control_tower_assets(
        limit=MAX_EVALUATION_ASSETS + 1,
        site_id=site_id,
    )
    if len(sites) > MAX_EVALUATION_SITES:
        raise EvaluationLimitExceeded("deterministic evaluation site limit exceeded")
    if len(sensors) > MAX_EVALUATION_SENSORS:
        raise EvaluationLimitExceeded("deterministic evaluation sensor limit exceeded")
    if len(assets) > MAX_EVALUATION_ASSETS:
        raise EvaluationLimitExceeded("deterministic evaluation asset limit exceeded")
    vulnerability_matches: list[dict[str, Any]] = []
    if include_vulnerability_matches:
        from .vulnerability_store import SqlVulnerabilityStore

        vulnerability_matches = SqlVulnerabilityStore().active_match_snapshot(
            site_id=site_id,
            **({"visible_units": visible_units} if visible_units is not None else {}),
        )
    matches_by_asset: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for match in vulnerability_matches:
        matches_by_asset.setdefault(
            (str(match.get("site_id") or ""), str(match.get("asset_id") or "")),
            [],
        ).append(match)
    for asset in assets:
        asset["vulnerability_matches"] = matches_by_asset.get(
            (str(asset.get("site_id") or ""), str(asset.get("asset_id") or "")),
            [],
        )
    return sites, sensors, assets


def evaluate_findings(
    *,
    trigger_type: str,
    requested_by: str | None = None,
    site_id: str | None = None,
    asset_id: str | None = None,
    sensor_id: str | None = None,
    rule_ids: Sequence[str] | None = None,
    now: datetime | None = None,
    findings_config: FindingsConfig | None = None,
    risk_config: RiskConfig | None = None,
    store: SqlFindingStore | InMemoryFindingStore | None = None,
    decision_store: SqlDecisionStore | None = None,
    verification_store: SqlVerificationStore | None = None,
    sites: Sequence[dict[str, Any]] | None = None,
    sensors: Sequence[dict[str, Any]] | None = None,
    assets: Sequence[dict[str, Any]] | None = None,
    match_scope: Sequence[str] | None = None,
    obligation_attempt: Any | None = None,
) -> EvaluationResult:
    """Evaluate findings, risk and decisions for a scope.

    ``match_scope`` names the vulnerability pairs a targeted run decided:
    only the vulnerability findings of those pairs (and of their
    components) are opened, updated or resolved.

    Every production evaluation of all vulnerability rules records, in its
    last write transaction, the finding obligations it covered: those its
    match snapshot saw, restricted to its pairs, asset or site. With
    ``obligation_attempt`` each write transaction also proves the attempt
    still owns its unit and the unit's residual pairs are as the snapshot
    read them; otherwise nothing is written.
    """

    if match_scope is not None:
        if not site_id or asset_id or sensor_id:
            raise ValueError("a match-scoped evaluation is scoped to one site")
        rule_ids = tuple(rule for rule in (rule_ids or VULNERABILITY_RULE_IDS) if rule in VULNERABILITY_RULE_IDS)
        if not rule_ids:
            raise ValueError("a match-scoped evaluation evaluates vulnerability rules only")
    if asset_id and not site_id:
        raise ValueError("asset-scoped evaluation requires site_id")
    if sensor_id and not site_id:
        raise ValueError("sensor-scoped evaluation requires site_id")
    if asset_id and sensor_id:
        raise ValueError("asset_id and sensor_id scopes are mutually exclusive")
    if sensor_id:
        if rule_ids is None:
            rule_ids = ("sensor-stale",)
        elif set(rule_ids) - {"sensor-stale"}:
            raise ValueError("sensor-scoped evaluation supports only sensor-stale")
    started_at = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    # Decisions are recomputed in production evaluations. A caller that injects
    # its own finding store (tests, in-memory demos) opts in explicitly.
    resolved_decision_store = decision_store or (SqlDecisionStore() if store is None else None)
    resolved_verification_store = verification_store or (SqlVerificationStore() if store is None else None)
    # Coverage is credited only when every input comes from this evaluation's own snapshot.
    covers = (
        store is None
        and sites is None
        and sensors is None
        and assets is None
        and not sensor_id
        and set(VULNERABILITY_RULE_IDS) <= set(rule_ids or VULNERABILITY_RULE_IDS)
    )
    if obligation_attempt is not None and not covers:
        from .finding_obligations import PermanentObligationError

        raise PermanentObligationError("a finding obligation attempt evaluates every vulnerability rule of its scope")
    visible_units: list[str] | None = [] if covers else None
    resolved_store = store or SqlFindingStore()
    run_id = resolved_store.begin_run(
        trigger_type=trigger_type,
        requested_by=requested_by,
        site_id=site_id,
        asset_id=asset_id,
        sensor_id=sensor_id,
        ruleset_version=RULESET_VERSION,
        started_at=started_at,
    )
    try:
        if sites is None or sensors is None or assets is None:
            vulnerability_rule_ids = {
                "vulnerable-component",
                "component-version-unavailable",
                "advisory-identity-uncertain",
            }
            loaded_sites, loaded_sensors, loaded_assets = _load_inputs(
                site_id=site_id,
                include_vulnerability_matches=(
                    rule_ids is None
                    or bool(set(rule_ids) & vulnerability_rule_ids)
                ),
                visible_units=visible_units,
            )
            sites = loaded_sites if sites is None else sites
            sensors = loaded_sensors if sensors is None else sensors
            assets = loaded_assets if assets is None else assets
        snapshot: EvaluationSnapshot = evaluate_rules(
            sites=sites,
            sensors=sensors,
            assets=assets,
            now=started_at,
            config=findings_config,
            rule_ids=rule_ids,
            site_id=site_id,
            asset_id=asset_id,
            sensor_id=sensor_id,
        )
        if match_scope is not None:
            snapshot = _restrict_to_matches(snapshot, site_id=str(site_id), assets=assets, match_ids=match_scope)
        hooks = _obligation_hooks(
            attempt=obligation_attempt,
            visible_units=visible_units,
            finding_run_id=run_id,
            assets=assets,
            match_scope=match_scope,
            asset_id=asset_id,
        )
        lifecycle: ReconcileResult = resolved_store.reconcile(
            run_id=run_id,
            snapshot=snapshot,
            evaluated_at=started_at,
            site_id=site_id,
            asset_id=asset_id,
            sensor_id=sensor_id,
            **({"stage_hook": hooks["findings"]} if hooks else {}),
        )
        risk_sites = [dict(item) for item in sites if not site_id or item.get("site_id") == site_id]
        risk_assets = [dict(item) for item in assets if not site_id or item.get("site_id") == site_id]
        active_findings = resolved_store.active_findings(site_id=site_id)
        asset_scores, site_scores = calculate_risk(
            sites=risk_sites,
            assets=risk_assets,
            findings=active_findings,
            config=risk_config,
        )
        completed_at = datetime.now(timezone.utc)
        resolved_store.replace_risk(
            run_id=run_id,
            asset_scores=asset_scores,
            site_scores=site_scores,
            calculated_at=completed_at,
            snapshot_at=started_at,
            site_id=site_id,
            **({"stage_hook": hooks["risk"]} if hooks else {}),
        )
        # The decision layer runs after findings and the Operational Attention
        # Score are settled, inside the same evaluation run. It reads only
        # findings and finding evidence; work tracking never reaches it.
        decisions = (
            resolved_decision_store.reconcile_decisions(
                run_id=run_id,
                evaluated_at=started_at,
                site_id=site_id,
                **({"stage_hook": hooks["decisions"]} if hooks else {}),
            )
            if resolved_decision_store is not None
            else DecisionReconcileResult(evaluated=0, changed=0, transitions=0)
        )
        # Verification history is recorded last, as a downstream read model of
        # the settled findings. Nothing it computes flows back into findings,
        # risk, or decisions, and it cannot resolve a finding. It runs in its
        # own transaction: a failure is recorded as a failed verification run
        # and never turns the settled evaluation into a failed one.
        verifications = _reconcile_verifications(
            resolved_verification_store,
            run_id=run_id,
            evaluated_at=started_at,
            site_id=site_id,
            asset_id=asset_id,
            sensor_id=sensor_id,
        )
        resolved_store.complete_run(
            run_id,
            snapshot=snapshot,
            result=lifecycle,
            completed_at=completed_at,
        )
        return EvaluationResult(
            run_id=run_id,
            trigger_type=trigger_type,
            scope_site_id=site_id,
            scope_asset_id=asset_id,
            scope_sensor_id=sensor_id,
            ruleset_version=RULESET_VERSION,
            evaluated_rule_ids=snapshot.evaluated_rule_ids,
            candidate_count=len(snapshot.candidates),
            opened_count=lifecycle.opened,
            updated_count=lifecycle.updated,
            reopened_count=lifecycle.reopened,
            resolved_count=lifecycle.resolved,
            asset_risk_count=len(asset_scores),
            site_risk_count=len(site_scores),
            data_as_of=snapshot.data_as_of,
            started_at=started_at,
            completed_at=completed_at,
            decision_evaluated_count=decisions.evaluated,
            decision_transition_count=decisions.transitions,
            verification_evaluated_count=verifications.evaluated,
            verification_transition_count=verifications.transitions,
            verification_status=verifications.status,
            verification_error_code=verifications.error_code,
        )
    except Exception as exc:
        try:
            resolved_store.fail_run(
                run_id,
                completed_at=datetime.now(timezone.utc),
                error_code=type(exc).__name__,
            )
        except Exception as record_exc:  # noqa: BLE001 - preserve the original error.
            LOGGER.warning(
                "failed to record deterministic evaluation failure safely: %s",
                type(record_exc).__name__,
            )
        raise


def _obligation_hooks(
    *,
    attempt: Any | None,
    visible_units: list[str] | None,
    finding_run_id: str,
    assets: Sequence[dict[str, Any]],
    match_scope: Sequence[str] | None,
    asset_id: str | None,
) -> dict[str, Any] | None:
    """Per-stage callbacks run inside each write transaction of the evaluation.

    The decisions transaction is the last: covering there means a unit is
    settled only when findings, risk and decisions all committed.
    """

    if attempt is None and not visible_units:
        return None
    from .finding_obligations import CoverageScope, cover, guard, require_visible_pairs

    # Match and asset inventories can be read in different snapshots. A match
    # detached from its asset was never presented to the rules.
    observed = {
        str(match["match_id"]): match["evaluated_at"]
        for asset in assets if asset_id is None or asset.get("asset_id") == asset_id
        for match in (asset.get("vulnerability_matches") or [])
        if isinstance(match, dict) and match.get("match_id") and match.get("evaluated_at") is not None
    }
    requested = None if match_scope is None else frozenset(map(str, match_scope))
    if requested is not None and requested.difference(observed):
        from .finding_obligations import InputsChanged

        raise InputsChanged("requested pair missing from finding inputs")
    expected = {key: observed[key] for key in requested} if requested is not None else {}
    scope = CoverageScope(
        observed_match_ids=frozenset(observed),
        visible_unit_ids=tuple(visible_units or ()),
        finding_run_id=finding_run_id,
        match_ids=frozenset(str(value) for value in match_scope) if match_scope is not None else None,
        asset_id=asset_id if match_scope is None else None,
    )

    def stage(name: str):
        def run(connection: Any) -> None:
            if name == "findings":
                require_visible_pairs(connection, scope)
            if attempt is not None:
                guard(connection, attempt, name, receipt=finding_run_id if name == "findings" else None,
                      expected=expected)
            if name == "decisions":
                cover(connection, scope, attempt=attempt)

        return run

    return {name: stage(name) for name in ("findings", "risk", "decisions")}


def _reconcile_verifications(
    store: SqlVerificationStore | None,
    *,
    run_id: str,
    evaluated_at: datetime,
    site_id: str | None,
    asset_id: str | None,
    sensor_id: str | None,
) -> VerificationReconcileResult:
    if store is None:
        return VerificationReconcileResult(evaluated=0, transitions=0, status="not-run")
    scope = {"site_id": site_id, "asset_id": asset_id, "sensor_id": sensor_id}
    try:
        return store.reconcile_verifications(run_id=run_id, evaluated_at=evaluated_at, **scope)
    except Exception as exc:  # noqa: BLE001 - core evaluation results are already settled.
        error_code = type(exc).__name__
        LOGGER.warning("verification reconcile failed safely: %s", error_code)
        try:
            return store.record_failed_run(run_id=run_id, error_code=error_code, at=evaluated_at, **scope)
        except Exception as record_exc:  # noqa: BLE001 - keep the failure visible in the result.
            LOGGER.warning("failed to record verification failure safely: %s", type(record_exc).__name__)
            return VerificationReconcileResult(evaluated=0, transitions=0, status="failed", error_code=error_code)


def evaluate_site_best_effort(
    *,
    site_id: str,
    trigger_type: str = "evidence-ingestion",
    requested_by: str = "control-tower",
    sensor_id: str | None = None,
) -> None:
    """Best-effort site evaluation that never fails its calling operation."""

    try:
        evaluate_findings(
            trigger_type=trigger_type,
            requested_by=requested_by,
            site_id=site_id,
            sensor_id=sensor_id,
        )
    except Exception as exc:  # noqa: BLE001 - ingestion must remain independent.
        LOGGER.warning(
            "post-ingestion deterministic finding evaluation failed safely: %s",
            type(exc).__name__,
        )
