"""Quarantine unadmitted evidence on operational reads, without rewriting history."""
from sqlalchemy import text

from .advisory_store import advisory_evaluation_scope


def bindings(connection):
    scope = advisory_evaluation_scope(connection)
    return {"mixed_history": bool(scope.excluded_import_ids), "lab_scope": not scope.operational, "operational_imports": sorted(scope.operational_import_ids)}


ADMITTED = "(:lab_scope OR a.catalog_import_id = ANY(CAST(:operational_imports AS text[])))"


RULES = ("vulnerable-component", "component-version-unavailable", "advisory-identity-uncertain")
RULE_SQL = "('vulnerable-component','component-version-unavailable','advisory-identity-uncertain')"

# A recycled advisory ID is not evidence of an operational evaluation. In a mixed
# archive require the latest recorded revision and activation after admission.
PAIR = ADMITTED + """ AND (:lab_scope OR NOT :mixed_history OR (
    SELECT h.current_advisory_checksum = a.checksum
       AND h.current_advisory_activation = a.activation
       AND h.current_status = vm.match_status
       AND h.evaluated_at >= admitted_import.imported_at
    FROM vulnerability_match_history h
    JOIN advisory_catalog_imports admitted_import ON admitted_import.import_id = a.catalog_import_id
    WHERE h.match_id = vm.match_id
    ORDER BY h.evaluated_at DESC, h.history_id DESC LIMIT 1
) IS TRUE)"""


def finding(alias):
    # Only local, fixed table aliases are substituted. No caller values.
    assert alias in {"findings", "f", "origin"}
    return f"""(:lab_scope OR {alias}.rule_id NOT IN {RULE_SQL} OR EXISTS (
        SELECT 1 FROM finding_evidence fe
        JOIN vulnerability_matches vm ON vm.match_id = fe.evidence_ref
        JOIN advisories a ON a.advisory_id = vm.advisory_id
        WHERE fe.finding_id = {alias}.finding_id AND fe.evidence_type = 'vulnerability-match'
          AND vm.site_id = {alias}.site_id AND vm.asset_id = {alias}.asset_id
          AND {PAIR}
          AND (:lab_scope OR NOT :mixed_history OR {alias}.evaluated_at >= vm.evaluated_at)
    ))"""


VISIBLE = finding("findings")
DECISION = finding("f")


def score(alias):
    # Never subtract estimated points from a persisted score. Withhold the entire
    # affected rollup while an active quarantined finding remains. Recalculation
    # alone cannot attest clean provenance for the aggregate on this schema.
    assert alias in {"asset_risk_scores", "site_risk_scores", "scores"}
    asset = "" if alias == "site_risk_scores" else f"AND origin.asset_id = {alias}.asset_id"
    return f"""(:lab_scope OR NOT EXISTS (
        SELECT 1 FROM findings origin
        WHERE origin.site_id = {alias}.site_id {asset}
          AND origin.rule_id IN {RULE_SQL}
          AND NOT {finding("origin")}
          AND (origin.status IN ('active', 'acknowledged') OR EXISTS (
               SELECT 1 FROM risk_factors rf WHERE rf.finding_id = origin.finding_id
                 AND rf.evaluation_run_id = {alias}.evaluation_run_id))
    ))"""


def allowed_candidates(connection, candidates):
    ids = {ev.evidence_ref for c in candidates if c.rule_id in RULES
           for ev in c.evidence if ev.evidence_type == "vulnerability-match"}
    if not ids:
        return set()
    rows = connection.execute(text("""
        SELECT vm.site_id, vm.asset_id, vm.match_id FROM vulnerability_matches vm
        JOIN advisories a ON a.advisory_id = vm.advisory_id
        WHERE vm.match_id = ANY(CAST(:ids AS text[])) AND """ + PAIR),
        {"ids": sorted(ids), **bindings(connection)})
    return set(map(tuple, rows))
