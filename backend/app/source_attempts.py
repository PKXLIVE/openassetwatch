"""Experimental source coverage. Only the SQL evaluator creates receipts."""
from __future__ import annotations

import hashlib
import json
from datetime import timezone

from sqlalchemy import text

from .advisory_store import advisory_evaluation_scope
from .product_identity import apply_product_identities, load_configured_product_mappings
from .vulnerability_coverage import (
    MAX_COVERAGE_PAIRS, CoverageComponent, CoverageSource, EvaluationEvidence,
    summarize_site_coverage,
)
from .vulnerability_matching import identity_basis
from .vulnerability_store import component_observation

# A retained signed catalog, its activation (including rollback), and its
# normalized import must agree. Enrichment-only catalogs have no such import.
_SOURCES = """
SELECT f.source_id, f.catalog_checksum, f.retained_at, f.manifest_expires_at,
       f.manifest_created_at, f.catalog_version, f.publisher_key_id,
       x.activation_id, x.created_at, i.import_id, i.source,
       array_agg(DISTINCT ac.ecosystem) FILTER (WHERE ac.ecosystem IS NOT NULL) AS ecosystems
FROM advisory_feed_catalogs f
JOIN advisory_catalog_activations x ON x.catalog_id=f.catalog_id
 AND x.source_id=f.source_id AND x.created_at=f.last_activated_at
JOIN advisory_catalog_imports i ON i.checksum=f.catalog_checksum
 AND i.catalog_version=f.catalog_version AND i.status='completed'
LEFT JOIN advisories a ON a.catalog_import_id=i.import_id AND a.current
LEFT JOIN advisory_affected_components ac ON ac.advisory_id=a.advisory_id
 AND a.withdrawn_at IS NULL
WHERE f.active
GROUP BY f.catalog_id, x.activation_id, i.import_id
HAVING count(DISTINCT a.advisory_id)=i.advisory_count
ORDER BY f.source_id
"""


def active_sources(connection):
    rows = connection.execute(text(_SOURCES)).mappings().all()
    # An operational database counts only proven operational sources: retained
    # laboratory or unproven activations are never coverage.
    scope = advisory_evaluation_scope(connection)
    if scope.operational:
        rows = [row for row in rows if row["import_id"] in scope.operational_import_ids]
    # Ambiguous activation timestamps cannot establish a current revision.
    seen = set()
    result = {}
    for row in rows:
        key = row["source_id"]
        if key in seen:
            result.pop(key, None)
        else:
            result[key] = dict(row, ecosystems=sorted(row["ecosystems"] or []))
        seen.add(key)
    return result


def _digest(row):
    # Keep the persisted observation encoding stable. A changed alias decision
    # changes identity_basis. Concurrent writes compare the raw name as well.
    fields = [row["site_id"], row["asset_id"], row["component_id"],
              row["last_seen_at"].astimezone(timezone.utc).isoformat(),
              component_observation(row, include_display_name=False), identity_basis(row)]
    return hashlib.sha256(json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _component(row):
    basis = identity_basis(row)
    reviewed = row.get("reviewed_product")
    ecosystem = row["ecosystem"]
    key = basis["canonical_identifier"]
    if reviewed:
        key = f"{reviewed['vendor']}/{reviewed['product']}"
    verified = bool(reviewed or (key and ecosystem != "generic" and not row.get("candidate_products")))
    return CoverageComponent(
        row["site_id"], row["component_id"], key or row["normalized_name"] or row["component_id"],
        ecosystem, None if row.get("version_evidence_withheld") else row["normalized_version"] or None,
        "verified" if verified else "uncertain", row["last_seen_at"],
    )


class AttemptBatch:
    """Capture only instrumented, complete source searches. No caller-supplied rows."""

    def __init__(self, sources, components):
        if len(sources) * len(components) > MAX_COVERAGE_PAIRS:
            raise ValueError("source evaluation budget exceeded")
        self.sources = sources
        self.rows = {}
        self.compared = {}
        self.finished = set()
        self.in_flight = None

    def begin(self, row):
        self.rows[row["component_id"]] = row

    def compare(self, row, affected, match):
        key = (row["component_id"], affected["catalog_import_id"])
        if match is None or match.match_status not in {"affected", "fixed", "not-affected"}:
            self.compared[key] = ("inconclusive", "insufficient-evidence")
        else:
            self.compared.setdefault(key, ("evaluated", "compared"))

    def write(self, connection, run_id, finished_at, *, failed=False):
        if not self.rows or not self.sources:
            return
        current = active_sources(connection)
        from .vulnerability_store import _COMPONENT_OBSERVATIONS_SQL

        params = {"component_ids": sorted(self.rows)}
        locked = connection.execute(text(_COMPONENT_OBSERVATIONS_SQL), params).mappings()
        pending = []
        for observed in locked:
            cid = observed["component_id"]
            row = self.rows[cid]
            if (observed["site_id"] != row["site_id"] or observed["asset_id"] != row["asset_id"]
                    or observed["last_seen_at"] != row["last_seen_at"]
                    or component_observation(observed) != component_observation(row)):
                continue
            comp = _component(row)
            if comp.observed_at > finished_at or comp.identity_state != "verified" or not comp.version:
                continue
            for key, src in self.sources.items():
                if (src != current.get(key) or comp.ecosystem not in src["ecosystems"]
                        or max(src["created_at"], src["retained_at"]) > finished_at):
                    continue
                if failed:
                    if self.in_flight != (cid, src["import_id"]):
                        continue
                    outcome, reason = "failed", "evaluation-failed"
                elif cid in self.finished:
                    outcome, reason = self.compared.get(
                        (cid, src["import_id"]), ("evaluated", "no-candidate"))
                else:
                    continue
                pending.append(dict(site=comp.site_id, cid=cid, run=run_id, activation=src["activation_id"],
                                    digest=_digest(row), observed=comp.observed_at, outcome=outcome,
                                    reason=reason, finished=finished_at))
        if pending:
            # The guarded running -> terminal transition owns this run. A
            # duplicate key is an invariant failure and aborts the transaction.
            connection.execute(text("""
                INSERT INTO vulnerability_source_attempts
                  (site_id, component_id, run_id, activation_id, observation_digest,
                   observed_at, outcome, reason_code, finished_at)
                SELECT :site, :cid, r.run_id, :activation, :digest,
                       :observed, :outcome, :reason, :finished
                FROM vulnerability_evaluation_runs r WHERE r.run_id=:run
                  AND (r.scope_site_id IS NULL OR r.scope_site_id=:site)
                  AND (r.scope_component_id IS NULL OR r.scope_component_id=:cid)
                  AND r.scope_advisory_id IS NULL
            """), pending)


class InvalidCursor(ValueError):
    pass


def _failures(connection, *, site=None):
    """Consecutive failed receipts since the last completed search of this observation."""
    return connection.execute(text("""
        WITH ranked AS (
            SELECT p.*, count(*) FILTER (WHERE outcome <> 'failed') OVER (
                PARTITION BY site_id, component_id, activation_id, observation_digest
                ORDER BY finished_at DESC, (outcome='failed') DESC, run_id DESC
                ROWS UNBOUNDED PRECEDING
            ) AS successes
            FROM vulnerability_source_attempts p
            WHERE (CAST(:site AS text) IS NULL OR site_id=:site)
              AND finished_at <= CURRENT_TIMESTAMP
        )
        SELECT site_id, component_id, activation_id, observation_digest,
               count(*) AS failures, max(finished_at) AS last_failure
        FROM ranked
        WHERE successes=0
        GROUP BY site_id, component_id, activation_id, observation_digest
        ORDER BY max(finished_at), site_id, component_id, activation_id
    """), {"site": site}).mappings()


def recover_source_attempts(store, *, limit=4):
    """One bounded drain using existing recovery timing and authenticated evaluation paths."""
    from .finding_obligations import MAX_AUTOMATIC_ATTEMPTS, current_time, retry_delay
    from .vulnerability_service import evaluate_vulnerabilities

    store.ensure_schema()
    started = 0
    with store._engine().begin() as connection:
        if not connection.execute(text(
            "SELECT pg_try_advisory_xact_lock(hashtext('openassetwatch-source-retry')::bigint)"
        )).scalar_one():
            return 0
        active = {s["activation_id"] for s in active_sources(connection).values()}
        if not active:
            return 0
        now = current_time(connection)
        mappings = load_configured_product_mappings()
        first_failure = None
        attempted = set()
        for failure in _failures(connection):
            if started >= min(limit, 4):
                break
            count = failure["failures"]
            activation = failure["activation_id"]
            cid = failure["component_id"]
            site = failure["site_id"]
            if (site, cid, activation) in attempted or activation not in active or count >= MAX_AUTOMATIC_ATTEMPTS:
                continue
            if now < failure["last_failure"] + retry_delay(cid, count):
                continue
            rows = store.components_for_matching(snapshot=connection, site_id=site, component_id=cid)
            if not rows or _digest(apply_product_identities(rows, mappings)[0]) != failure["observation_digest"]:
                continue
            attempted.add((site, cid, activation))
            started += 1
            try:
                evaluate_vulnerabilities(
                    trigger_type="source-coverage-retry", requested_by="control-tower",
                    site_id=site, component_id=cid, update_findings=True, store=store,
                    retry_activation=activation,
                )
            except Exception as exc:
                # Keep the failure observable after servicing other due pairs.
                if first_failure is None:
                    first_failure = exc
    if first_failure is not None:
        raise first_failure
    return started


def site_coverage(store, site_id, *, cursor=None, limit=50):
    """One authenticated site, one consistent snapshot, no VM or raw failure text."""
    store.ensure_schema()
    with store._engine().execution_options(isolation_level="REPEATABLE READ").begin() as connection:
        now = connection.execute(text("SELECT CURRENT_TIMESTAMP")).scalar_one()
        sources = active_sources(connection)
        rows = store.components_for_matching(site_id=site_id, snapshot=connection, limit=100001)
        if len(rows) > 100000 or len(rows) * len(sources) > MAX_COVERAGE_PAIRS:
            raise ValueError("site coverage budget exceeded")
        mapped = apply_product_identities(rows, load_configured_product_mappings())
        components = [_component(row) for row in mapped]
        digests = {row["component_id"]: _digest(row) for row in mapped}
        by_activation = {src["activation_id"]: key for key, src in sources.items()}
        from .finding_obligations import MAX_AUTOMATIC_ATTEMPTS
        retries = {"pending": 0, "exhausted": 0}
        for failure in _failures(connection, site=site_id):
            if (failure["activation_id"] in by_activation
                    and digests.get(failure["component_id"]) == failure["observation_digest"]):
                retries["exhausted" if failure["failures"] >= MAX_AUTOMATIC_ATTEMPTS else "pending"] += 1
        latest = connection.execute(text("""
            SELECT DISTINCT ON (component_id, activation_id)
                component_id, activation_id, observation_digest, outcome, reason_code,
                run_id, finished_at
            FROM vulnerability_source_attempts
            WHERE site_id=:site AND activation_id=ANY(CAST(:ids AS text[]))
              AND finished_at <= CURRENT_TIMESTAMP
            ORDER BY component_id, activation_id, finished_at DESC,
                     (outcome='failed') DESC, run_id DESC
            LIMIT :cap
        """), {"site": site_id, "ids": list(by_activation), "cap": MAX_COVERAGE_PAIRS + 1}).mappings().all()
    if len(latest) > MAX_COVERAGE_PAIRS:
        raise ValueError("site evidence budget exceeded")
    attempts = []
    reasons = {}
    for row in latest:
        cid = row["component_id"]
        if digests.get(cid) != row["observation_digest"]:
            continue
        key = by_activation[row["activation_id"]]
        src = sources[key]
        if max(src["created_at"], src["retained_at"]) > now:
            continue
        status = row["outcome"]
        attempts.append(EvaluationEvidence(
            site_id, cid, key, "sha256:" + src["catalog_checksum"],
            "completed" if status == "evaluated" else status,
            row["finished_at"], row["run_id"], row["reason_code"] if status == "failed" else None,
        ))
        reasons[cid, key] = row["reason_code"]
    # Bind page positions to this site's ordered proof set. No cursor values
    # enter a query or influence authorization.
    token = hashlib.sha256(json.dumps([
        site_id, sorted(digests.items()), sorted(by_activation),
        [(e.component_id, e.source_id, e.run_id) for e in attempts],
    ]).encode()).hexdigest()
    offset = 0
    if cursor:
        prefix, _, number = cursor.partition(".")
        if prefix != token or not number.isascii() or not number.isdecimal() or len(number) > 8:
            raise InvalidCursor
        offset = int(number)
        if offset >= len(rows) * len(sources):
            raise InvalidCursor
    report = summarize_site_coverage(site_id, components, [
        CoverageSource(key, frozenset(src["ecosystems"]), "sha256:" + src["catalog_checksum"],
                       src["created_at"], src["retained_at"],
                       src["manifest_expires_at"] - src["manifest_created_at"], exhaustive_scope=False)
        for key, src in sources.items()
    ], attempts, [], generated_at=now, detail_offset=offset, detail_limit=limit)
    for item in report["by_source"]:
        src = sources[item["source_id"]]
        item.update(scope="observed" if src["ecosystems"] else "no-current-advisories",
                    activation_id=src["activation_id"], catalog_version=src["catalog_version"],
                    expires_at=src["manifest_expires_at"].isoformat(), publisher_key_id=src["publisher_key_id"])
        if src["manifest_expires_at"] <= now:
            item["freshness"] = "stale"
    report["staleness"]["stale_sources"] = [
        item["source_id"] for item in report["by_source"] if item["freshness"] == "stale"
    ]
    for item in report["details"]:
        item["attempt_reason"] = reasons.get((item["component_id"], item["source_id"]))
    report["source_recovery"] = retries
    report["next_cursor"] = f"{token}.{offset + limit}" if offset + limit < report["pair_count"] else None
    return report
