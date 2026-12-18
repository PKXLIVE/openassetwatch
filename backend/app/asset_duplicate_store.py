"""Site-scoped persistence for duplicate candidates and reviewed identity merges.

Every write takes an open READ COMMITTED connection and first acquires the
site's transaction-scoped duplicate lock, before any other statement, so each
statement after it sees work committed by the previous lock holder and refresh,
review, merge and revert of one site are serialized. Rows read for a decision
are then locked (candidates FOR UPDATE, assets FOR SHARE). Nothing here deletes or re-keys an asset, finding,
component, match, classification or evidence row; a merge records lineage and
an immutable reconciliation ledger. See ``migration_sql/0021_asset_duplicates.sql``.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from typing import Any

from sqlalchemy import text

from .asset_duplicate_detection import (
    DETECTOR_VERSION,
    AssetFacts,
    DetectionCapacityError,
    detect_candidates,
)

MAX_REFERENCES = 5000
MAX_PAGE = 200
STATES = ("open", "dismissed", "merged", "superseded")
_FIELDS = ("hostname", "primary_ip", "mac", "os", "platform", "source_agent_id")
_KEY = re.compile(r"^[A-Za-z0-9._:-]{16,80}$")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


class AssetDuplicateError(Exception):
    """A refusal with an HTTP status and a stable machine code. Details never echo private input."""

    def __init__(self, status: int, code: str, detail: str, *, reasons: tuple[str, ...] = ()) -> None:
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail
        self.reasons = reasons


class _ReferenceCapacityError(Exception):
    """An incomplete reference census cannot be used to review a merge."""


def _digest(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)
    return hashlib.sha256(encoded.encode("ascii")).hexdigest()


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def clean_reason(value: object, *, required: bool) -> str | None:
    if value is None or (isinstance(value, str) and not value.strip()):
        if required:
            raise AssetDuplicateError(400, "reason_required", "a reason is required")
        return None
    if not isinstance(value, str) or len(value) > 500 or _CONTROL.search(value):
        raise AssetDuplicateError(400, "invalid_reason", "the reason is not acceptable")
    return value.strip()


def lock_site(connection: Any, site_id: str) -> datetime:
    """Serialize duplicate work for one existing site and return the database time."""

    # The lock is the transaction's first statement, so later statements see the previous holder's commit.
    connection.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                       {"key": "oaw.asset-duplicates:" + site_id})
    exists = connection.execute(text("SELECT 1 FROM sites WHERE site_id = :site FOR SHARE"),
                                {"site": site_id}).scalar()
    if not exists:
        raise AssetDuplicateError(404, "site_not_found", "site not found")
    return connection.execute(text("SELECT clock_timestamp()")).scalar_one()


def _retired(connection: Any, site_id: str) -> set[str]:
    return set(connection.execute(text(
        "SELECT retired_asset_id FROM asset_identity_merges WHERE site_id = :site AND state = 'merged'"),
        {"site": site_id}).scalars())


def survivor_for(connection: Any, site_id: str, asset_id: str) -> str | None:
    """Lineage lookup for integration: the survivor an asset is currently retired into, if any."""

    return connection.execute(text(
        "SELECT survivor_asset_id FROM asset_identity_merges "
        "WHERE site_id = :site AND retired_asset_id = :asset AND state = 'merged'"),
        {"site": site_id, "asset": asset_id}).scalar_one_or_none()


def _asset_rows(connection: Any, site_id: str, asset_ids: tuple[str, ...] | None = None,
                *, lock: bool = False, limit: int = 5001) -> dict[str, dict]:
    where = "site_id = :site" + (" AND asset_id = ANY(:ids)" if asset_ids is not None else "")
    rows = connection.execute(text(
        "SELECT asset_id, hostname, primary_ip, mac, os, platform, source_agent_id, last_seen_at, updated_at "
        f"FROM control_tower_assets WHERE {where} ORDER BY asset_id LIMIT {int(limit)}"
        + (" FOR SHARE" if lock else "")),
        {"site": site_id, "ids": list(asset_ids or ())}).mappings().all()
    return {row["asset_id"]: dict(row) for row in rows}


def _facts(row: dict) -> AssetFacts:
    return AssetFacts(asset_id=row["asset_id"], hostname=row["hostname"], primary_ip=row["primary_ip"],
                      mac=row["mac"], source_agent_id=row["source_agent_id"], os=row["os"],
                      platform=row["platform"], last_seen_at=row["last_seen_at"])


def _snapshot(row: dict) -> dict:
    return {**{field: row.get(field) for field in _FIELDS}, "asset_id": row["asset_id"],
            "last_seen_at": _iso(row.get("last_seen_at")), "updated_at": _iso(row.get("updated_at"))}


def _event(connection: Any, *, site_id: str, event_type: str, revision: int, actor: str, at: datetime,
           candidate_id: str | None = None, merge_id: str | None = None, details: dict | None = None) -> None:
    connection.execute(text(
        "INSERT INTO asset_duplicate_events (site_id, candidate_id, merge_id, event_type, revision, actor_id, "
        "occurred_at, details_json) VALUES (:site, :candidate, :merge, :type, :revision, :actor, :at, "
        "CAST(:details AS JSONB))"),
        {"site": site_id, "candidate": candidate_id, "merge": merge_id, "type": event_type, "revision": revision,
         "actor": actor, "at": at, "details": json.dumps(details or {}, sort_keys=True)})


def _set_candidate(connection: Any, cid: str, *, state: str, revision: int, at: datetime,
                   evaluation: Any = None, dismissed_reason: str | None = None) -> None:
    params = {"cid": cid, "state": state, "revision": revision, "at": at, "reason": dismissed_reason}
    extra = ""
    if evaluation is not None:
        extra = (", confidence = :confidence, score = :score, evaluation_json = CAST(:evaluation AS JSONB), "
                 "evidence_digest = :digest, last_refreshed_at = :at")
        params.update(confidence=evaluation.confidence, score=evaluation.score,
                      evaluation=json.dumps(evaluation.as_dict(), sort_keys=True), digest=evaluation.evidence_digest)
    connection.execute(text(
        "UPDATE asset_duplicate_candidates SET state = :state, revision = :revision, updated_at = :at, "
        f"dismissed_reason = :reason{extra} WHERE candidate_id = :cid"), params)


# ----- refresh ------------------------------------------------------------------

def _detect_site(connection: Any, site_id: str) -> dict:
    """Apply the same active-site identity rules at refresh and preview."""
    retired = _retired(connection, site_id)
    rows = _asset_rows(connection, site_id, limit=5001 + len(retired))
    active = [_facts(row) for asset_id, row in rows.items() if asset_id not in retired]
    if len(active) > 5000:
        raise AssetDuplicateError(503, "detection_capacity", "too many assets for one detection pass")
    try:
        return {c.candidate_id: c for c in detect_candidates(site_id, active)}
    except DetectionCapacityError:
        raise AssetDuplicateError(503, "detection_capacity", "too many candidates for one detection pass") from None


def refresh(connection: Any, site_id: str, *, actor: str) -> dict:
    """Recompute the site's candidates. Never merges; dismissed pairs reopen only on changed evidence."""

    now = lock_site(connection, site_id)
    detected = _detect_site(connection, site_id)
    existing = {row["candidate_id"]: dict(row) for row in connection.execute(text(
        "SELECT candidate_id, state, revision, evidence_digest FROM asset_duplicate_candidates "
        "WHERE site_id = :site FOR UPDATE"), {"site": site_id}).mappings()}
    counts = dict.fromkeys(("detected", "evidence_changed", "reopened", "superseded", "unchanged"), 0)
    # Retired identities are not re-detected; new observations of them are surfaced for review instead.
    counts["retired_reobserved"] = connection.execute(text(
        "SELECT COUNT(*) FROM asset_identity_merges m JOIN control_tower_assets a "
        "ON a.site_id = m.site_id AND a.asset_id = m.retired_asset_id "
        "WHERE m.site_id = :site AND m.state = 'merged' AND a.last_seen_at > m.merged_at"),
        {"site": site_id}).scalar_one()
    for cid, candidate in sorted(detected.items()):
        current = existing.get(cid)
        if current is None:
            connection.execute(text(
                "INSERT INTO asset_duplicate_candidates (candidate_id, site_id, asset_a, asset_b, detector_version, "
                "confidence, score, evaluation_json, evidence_digest, state, revision, first_detected_at, "
                "last_refreshed_at, updated_at) VALUES (:cid, :site, :a, :b, :version, :confidence, :score, "
                "CAST(:evaluation AS JSONB), :digest, 'open', 1, :at, :at, :at)"),
                {"cid": cid, "site": site_id, "a": candidate.asset_a, "b": candidate.asset_b,
                 "version": DETECTOR_VERSION, "confidence": candidate.confidence, "score": candidate.score,
                 "evaluation": json.dumps(candidate.as_dict(), sort_keys=True),
                 "digest": candidate.evidence_digest, "at": now})
            _event(connection, site_id=site_id, candidate_id=cid, event_type="detected", revision=1, actor=actor,
                   at=now, details={"confidence": candidate.confidence})
            counts["detected"] += 1
            continue
        state, revision = current["state"], current["revision"]
        changed = current["evidence_digest"] != candidate.evidence_digest
        if state == "merged" or (state in ("open", "dismissed") and not changed):
            if state != "merged":
                connection.execute(text("UPDATE asset_duplicate_candidates SET last_refreshed_at = :at "
                                        "WHERE candidate_id = :cid"), {"at": now, "cid": cid})
            counts["unchanged"] += 1
            continue
        if state == "open":
            _set_candidate(connection, cid, state="open", revision=revision + 1, at=now, evaluation=candidate)
            _event(connection, site_id=site_id, candidate_id=cid, event_type="evidence-changed",
                   revision=revision + 1, actor=actor, at=now, details={"confidence": candidate.confidence})
            counts["evidence_changed"] += 1
        else:  # dismissed with changed evidence, or superseded and detected again
            _set_candidate(connection, cid, state="open", revision=revision + 1, at=now, evaluation=candidate)
            _event(connection, site_id=site_id, candidate_id=cid, event_type="reopened", revision=revision + 1,
                   actor=actor, at=now, details={"previous_state": state})
            counts["reopened"] += 1
    for cid, current in sorted(existing.items()):
        if cid not in detected and current["state"] in ("open", "dismissed"):
            _set_candidate(connection, cid, state="superseded", revision=current["revision"] + 1, at=now)
            _event(connection, site_id=site_id, candidate_id=cid, event_type="superseded",
                   revision=current["revision"] + 1, actor=actor, at=now, details={"cause": "no-longer-detected"})
            counts["superseded"] += 1
    return {"site_id": site_id, "detector_version": DETECTOR_VERSION, "refreshed_at": _iso(now), **counts}


# ----- reads --------------------------------------------------------------------

def _candidate(connection: Any, site_id: str, cid: str, *, lock: bool = False) -> dict:
    if not re.fullmatch(r"adc_[0-9a-f]{32}", cid):
        raise AssetDuplicateError(404, "candidate_not_found", "candidate not found")
    row = connection.execute(text(
        "SELECT * FROM asset_duplicate_candidates WHERE site_id = :site AND candidate_id = :cid"
        + (" FOR UPDATE" if lock else "")), {"site": site_id, "cid": cid}).mappings().one_or_none()
    if row is None:
        raise AssetDuplicateError(404, "candidate_not_found", "candidate not found")
    return dict(row)


def _candidate_view(row: dict, assets: dict[str, dict]) -> dict:
    evaluation = row["evaluation_json"]
    return {
        "candidate_id": row["candidate_id"], "site_id": row["site_id"], "state": row["state"],
        "revision": row["revision"], "detector_version": row["detector_version"],
        "confidence": row["confidence"], "score": row["score"], "signals": evaluation["signals"],
        "conflicts": evaluation["conflicts"], "blocking": evaluation["blocking"],
        "requires_acknowledgement": evaluation["requires_acknowledgement"],
        "dismissed_reason": row["dismissed_reason"],
        "assets": [_snapshot(assets[a]) if a in assets else {"asset_id": a, "missing": True}
                   for a in (row["asset_a"], row["asset_b"])],
        "first_detected_at": _iso(row["first_detected_at"]), "last_refreshed_at": _iso(row["last_refreshed_at"]),
        "updated_at": _iso(row["updated_at"]),
    }


def list_candidates(connection: Any, site_id: str, *, state: str, limit: int, offset: int) -> dict:
    if state not in (*STATES, "all") or not 1 <= limit <= MAX_PAGE or not 0 <= offset <= 100000:
        raise AssetDuplicateError(400, "invalid_query", "invalid candidate query")
    params = {"site": site_id, "state": state, "limit": limit, "offset": offset}
    where = "site_id = :site" + ("" if state == "all" else " AND state = :state")
    total = connection.execute(text(f"SELECT COUNT(*) FROM asset_duplicate_candidates WHERE {where}"),
                               params).scalar_one()
    rows = [dict(r) for r in connection.execute(text(
        f"SELECT * FROM asset_duplicate_candidates WHERE {where} "
        "ORDER BY score DESC, candidate_id LIMIT :limit OFFSET :offset"), params).mappings()]
    ids = tuple(sorted({a for r in rows for a in (r["asset_a"], r["asset_b"])}))
    assets = _asset_rows(connection, site_id, ids) if ids else {}
    return {"site_id": site_id, "state": state, "total": total, "offset": offset,
            "items": [_candidate_view(r, assets) for r in rows]}


def _references(connection: Any, site_id: str, survivor: str, retired: str) -> list[dict]:
    p = {"site": site_id, "survivor": survivor, "retired": retired}
    refs: list[dict] = []
    # Each query stops one row past the ceiling, so an oversized site is refused without loading it.
    bound = f" LIMIT {MAX_REFERENCES + 1}"

    def read(sql, params):
        rows = connection.execute(text(sql + bound), params).mappings().all()
        if len(rows) > MAX_REFERENCES:
            raise _ReferenceCapacityError
        return rows

    def add(kind, ref_id, disposition, counterpart, snapshot):
        if len(refs) >= MAX_REFERENCES:
            raise _ReferenceCapacityError
        refs.append({"reference_kind": kind, "reference_id": str(ref_id), "disposition": disposition,
                     "counterpart_id": counterpart, "snapshot": snapshot})

    survivor_rules = {r["rule_id"]: r["finding_id"] for r in read(
        "SELECT rule_id, finding_id FROM findings WHERE site_id = :site AND subject_type = 'asset' "
        "AND asset_id = :survivor ORDER BY finding_id DESC", p)}
    for r in read(
            "SELECT finding_id, rule_id, status, severity FROM findings WHERE site_id = :site "
            "AND subject_type = 'asset' AND asset_id = :retired ORDER BY finding_id", p):
        counterpart = survivor_rules.get(r["rule_id"])
        add("finding", r["finding_id"], "same-rule-on-survivor" if counterpart else "unique-to-retired",
            counterpart, {"rule_id": r["rule_id"], "status": r["status"], "severity": r["severity"]})

    identity = ("ecosystem, COALESCE(canonical_identifier, normalized_name) AS identity, normalized_version, "
                "architecture, install_scope")
    survivor_components = {}
    for r in read(
            f"SELECT component_id, {identity} FROM asset_components WHERE site_id = :site AND asset_id = :survivor "
            "ORDER BY component_id", p):
        survivor_components.setdefault(
            (r["ecosystem"], r["identity"], r["normalized_version"], r["architecture"], r["install_scope"]),
            r["component_id"])
    for r in read(
            f"SELECT component_id, active, {identity} FROM asset_components WHERE site_id = :site "
            "AND asset_id = :retired ORDER BY component_id", p):
        key = (r["ecosystem"], r["identity"], r["normalized_version"], r["architecture"], r["install_scope"])
        counterpart = survivor_components.get(key)
        # Components are matched only by full identity, never by address or name alone.
        add("component", r["component_id"], "equivalent-on-survivor" if counterpart else "retained-distinct",
            counterpart, {"ecosystem": r["ecosystem"], "identity": r["identity"],
                          "version": r["normalized_version"], "active": r["active"]})

    # A match is equivalent only for the same advisory on a component of the same full identity.
    match_sql = ("SELECT m.match_id, m.advisory_id, m.component_id, m.match_status, c.ecosystem, "
                 "COALESCE(c.canonical_identifier, c.normalized_name) AS identity, c.normalized_version, "
                 "c.architecture, c.install_scope FROM vulnerability_matches m "
                 "JOIN asset_components c ON c.component_id = m.component_id "
                 "WHERE m.site_id = :site AND m.asset_id = :asset ORDER BY m.match_id")
    survivor_matches = {}
    for r in read(match_sql, {**p, "asset": survivor}):
        survivor_matches.setdefault((r["advisory_id"], r["ecosystem"], r["identity"], r["normalized_version"],
                                     r["architecture"], r["install_scope"]), r["match_id"])
    for r in read(match_sql, {**p, "asset": retired}):
        counterpart = survivor_matches.get((r["advisory_id"], r["ecosystem"], r["identity"], r["normalized_version"],
                                            r["architecture"], r["install_scope"]))
        add("vulnerability-match", r["match_id"], "equivalent-on-survivor" if counterpart else "unique-to-retired",
            counterpart, {"advisory_id": r["advisory_id"], "component_id": r["component_id"],
                          "match_status": r["match_status"]})

    def single(kind, sql, snapshot_fields):
        retired_rows = read(sql, {**p, "asset": retired})
        survivor_keys = {r["ref"] for r in read(sql, {**p, "asset": survivor})}
        for r in retired_rows:
            present = r["ref"] in survivor_keys
            add(kind, r["ref"], "survivor-authoritative" if present else "carried-for-review",
                f"{survivor}" if present else None, {f: r[f] for f in snapshot_fields})

    single("classification", "SELECT 'classification' AS ref, classification_id, category, status "
           "FROM asset_classifications WHERE site_id = :site AND asset_id = :asset",
           ("classification_id", "category", "status"))
    single("exposure-subject", "SELECT service_key AS ref, revision FROM exposure_evidence_subjects "
           "WHERE site_id = :site AND asset_id = :asset ORDER BY service_key", ("revision",))
    single("importance", "SELECT 'importance' AS ref, importance, assignment_state, revision "
           "FROM asset_importance_assignments WHERE site_id = :site AND asset_id = :asset",
           ("importance", "assignment_state", "revision"))
    return refs


def preview(connection: Any, site_id: str, cid: str, survivor: str, *, lock: bool = False,
            complete: bool = False) -> dict:
    """The full reviewable plan for merging one candidate into an explicitly selected survivor."""

    row = _candidate(connection, site_id, cid, lock=lock)
    if survivor not in (row["asset_a"], row["asset_b"]):
        raise AssetDuplicateError(400, "invalid_survivor", "the survivor must be one asset of the candidate")
    retired = row["asset_b"] if survivor == row["asset_a"] else row["asset_a"]
    assets = _asset_rows(connection, site_id, (survivor, retired), lock=lock)
    blocking: list[str] = []
    if row["state"] != "open":
        blocking.append("candidate-not-open")
    evaluation = None
    if survivor not in assets or retired not in assets:
        blocking.append("asset-missing")
    else:
        # Pair-local facts can remain identical while shared identity evidence
        # becomes ambiguous elsewhere at the site. Require current discovery
        # to still admit the pair, using the same rules as refresh.
        evaluation = _detect_site(connection, site_id).get(cid)
        if evaluation is None or evaluation.evidence_digest != row["evidence_digest"]:
            blocking.append("evidence-changed")
        if evaluation is not None:
            blocking.extend(c.code for c in evaluation.conflicts if c.blocking)
    active = connection.execute(text(
        "SELECT survivor_asset_id, retired_asset_id FROM asset_identity_merges WHERE site_id = :site "
        "AND state = 'merged' AND (retired_asset_id = ANY(:ids) OR survivor_asset_id = :retired)"),
        {"site": site_id, "ids": [survivor, retired], "retired": retired}).mappings().all()
    if any(m["retired_asset_id"] in (survivor, retired) for m in active):
        blocking.append("asset-already-retired")
    if any(m["survivor_asset_id"] == retired for m in active):
        blocking.append("retired-asset-has-merged-identities")
    references = []
    references_over_capacity = False
    try:
        if survivor in assets and retired in assets:
            references = _references(connection, site_id, survivor, retired)
    except _ReferenceCapacityError:
        # Never display partial counterpart dispositions as a complete ledger.
        references_over_capacity = True
        blocking.append("too-many-references")
    counts: dict[str, dict[str, int]] = {}
    for ref in references:
        bucket = counts.setdefault(ref["reference_kind"], {})
        bucket[ref["disposition"]] = bucket.get(ref["disposition"], 0) + 1
    snapshots = {a: _snapshot(assets[a]) for a in (survivor, retired) if a in assets}
    differences = [{"field": f, "survivor": snapshots.get(survivor, {}).get(f), "retired": snapshots.get(retired, {}).get(f)}
                   for f in _FIELDS if snapshots.get(survivor, {}).get(f) != snapshots.get(retired, {}).get(f)]
    requires_ack = bool(evaluation and evaluation.requires_acknowledgement)
    plan = {
        "candidate_id": cid, "candidate_revision": row["revision"], "evidence_digest": row["evidence_digest"],
        "survivor_asset_id": survivor, "retired_asset_id": retired, "assets": snapshots,
        "references": references, "blocking": sorted(set(blocking)), "requires_acknowledgement": requires_ack,
    }
    return {
        "site_id": site_id, "candidate_id": cid, "candidate_revision": row["revision"],
        "candidate_state": row["state"], "survivor_asset_id": survivor, "retired_asset_id": retired,
        "survivor": snapshots.get(survivor), "retired": snapshots.get(retired),
        "field_differences": differences, "reference_counts": counts, "references": references if complete else references[:500],
        "references_truncated": references_over_capacity or (not complete and len(references) > 500),
        "blocking": plan["blocking"],
        "requires_acknowledgement": requires_ack,
        "conflicts": evaluation.as_dict()["conflicts"] if evaluation else [],
        "effects": [
            "EXPERIMENTAL, record-only: the merge records lineage and a reconciliation ledger; inventory, findings, "
            "scoring and ingestion do not yet read it.",
            "The retired asset is kept with all its evidence and marked as merged into the survivor.",
            "No asset, finding, component, match or evidence row is deleted or re-keyed.",
            "Each reference of the retired asset is recorded with its reconciliation disposition.",
            "The merge can be reverted; lineage and audit records are kept.",
        ],
        "preview_digest": _digest(plan),
    }


# ----- decisions ----------------------------------------------------------------

def _merge_view(connection: Any, site_id: str, mid: str, *, include_references: bool = True) -> dict:
    row = connection.execute(text("SELECT * FROM asset_identity_merges WHERE site_id = :site AND merge_id = :mid"),
                             {"site": site_id, "mid": mid}).mappings().one_or_none()
    if row is None:
        raise AssetDuplicateError(404, "merge_not_found", "merge not found")
    view = {
        "merge_id": row["merge_id"], "site_id": row["site_id"], "candidate_id": row["candidate_id"],
        "survivor_asset_id": row["survivor_asset_id"], "retired_asset_id": row["retired_asset_id"],
        "state": row["state"], "revision": row["revision"], "preview_digest": row["preview_digest"],
        "conflicts_acknowledged": row["conflicts_acknowledged"], "reason": row["reason"],
        "actor_id": row["actor_id"], "merged_at": _iso(row["merged_at"]), "reverted_at": _iso(row["reverted_at"]),
        "reverted_by": row["reverted_by"], "revert_reason": row["revert_reason"],
        "retired_snapshot": row["retired_snapshot_json"], "survivor_snapshot": row["survivor_snapshot_json"],
    }
    view["reference_total"] = connection.execute(text(
        "SELECT COUNT(*) FROM asset_identity_merge_references WHERE merge_id = :mid"), {"mid": mid}).scalar_one()
    if include_references:
        # The record keeps every reference; one reply lists at most 1000 so it stays within transport bounds.
        view["references"] = [
            {"reference_kind": r["reference_kind"], "reference_id": r["reference_id"],
             "disposition": r["disposition"], "counterpart_id": r["counterpart_id"], "snapshot": r["snapshot_json"]}
            for r in connection.execute(text(
                "SELECT * FROM asset_identity_merge_references WHERE merge_id = :mid "
                "ORDER BY reference_kind, reference_id LIMIT 1000"), {"mid": mid}).mappings()]
        view["references_truncated"] = view["reference_total"] > len(view["references"])
    return view


def merge(connection: Any, site_id: str, cid: str, *, actor: str, expected_revision: int, survivor: str,
          preview_digest: str, idempotency_key: str, acknowledge_conflicts: bool, reason: object) -> dict:
    """Execute one reviewed merge. Replays of the same request return the original result."""

    if not _KEY.fullmatch(idempotency_key or "") or not re.fullmatch(r"[0-9a-f]{64}", preview_digest or ""):
        raise AssetDuplicateError(400, "invalid_request", "invalid merge request")
    cleaned = clean_reason(reason, required=True)
    now = lock_site(connection, site_id)
    request_digest = _digest({"candidate_id": cid, "expected_revision": expected_revision, "survivor": survivor,
                              "preview_digest": preview_digest, "acknowledge": acknowledge_conflicts,
                              "reason": cleaned})
    prior = connection.execute(text(
        "SELECT merge_id, request_digest FROM asset_identity_merges WHERE site_id = :site AND idempotency_key = :key"),
        {"site": site_id, "key": idempotency_key}).mappings().one_or_none()
    if prior is not None:
        if prior["request_digest"] != request_digest:
            raise AssetDuplicateError(409, "idempotency_key_reused", "the idempotency key was used for another request")
        return {**_merge_view(connection, site_id, prior["merge_id"], include_references=False), "replayed": True}
    plan = preview(connection, site_id, cid, survivor, lock=True, complete=True)
    if plan["candidate_revision"] != expected_revision:
        raise AssetDuplicateError(409, "stale_revision", "the candidate changed; review it again")
    if plan["blocking"]:
        stale = {"evidence-changed", "candidate-not-open", "asset-missing"} & set(plan["blocking"])
        raise AssetDuplicateError(409, "stale_candidate" if stale else "unsafe_merge",
                                  "the merge cannot proceed", reasons=tuple(plan["blocking"]))
    if plan["preview_digest"] != preview_digest:
        raise AssetDuplicateError(409, "stale_preview", "the merge preview changed; review it again")
    if plan["requires_acknowledgement"] and not acknowledge_conflicts:
        raise AssetDuplicateError(409, "acknowledgement_required", "conflicting evidence must be acknowledged")
    full = plan
    references = full["references"]
    retired = full["retired_asset_id"]
    mid = "adm_" + hashlib.sha256(f"{site_id}\x00{idempotency_key}".encode()).hexdigest()[:32]
    connection.execute(text(
        "INSERT INTO asset_identity_merges (merge_id, site_id, candidate_id, survivor_asset_id, retired_asset_id, "
        "state, revision, preview_digest, idempotency_key, request_digest, conflicts_acknowledged, reason, actor_id, "
        "retired_snapshot_json, survivor_snapshot_json, merged_at) VALUES (:mid, :site, :cid, :survivor, :retired, "
        "'merged', 1, :preview, :key, :request, :ack, :reason, :actor, CAST(:rs AS JSONB), CAST(:ss AS JSONB), :at)"),
        {"mid": mid, "site": site_id, "cid": cid, "survivor": survivor, "retired": retired,
         "preview": preview_digest, "key": idempotency_key, "request": request_digest,
         "ack": bool(acknowledge_conflicts and plan["requires_acknowledgement"]), "reason": cleaned,
         "actor": actor, "rs": json.dumps(full["retired"], sort_keys=True),
         "ss": json.dumps(full["survivor"], sort_keys=True), "at": now})
    record_references(connection, mid, references)
    _set_candidate(connection, cid, state="merged", revision=expected_revision + 1, at=now)
    for other in connection.execute(text(
            "SELECT candidate_id, revision FROM asset_duplicate_candidates WHERE site_id = :site "
            "AND candidate_id <> :cid AND state IN ('open', 'dismissed') AND (asset_a = :r OR asset_b = :r) "
            "ORDER BY candidate_id FOR UPDATE"), {"site": site_id, "cid": cid, "r": retired}).mappings().all():
        _set_candidate(connection, other["candidate_id"], state="superseded", revision=other["revision"] + 1, at=now)
        _event(connection, site_id=site_id, candidate_id=other["candidate_id"], event_type="superseded",
               revision=other["revision"] + 1, actor=actor, at=now, details={"cause": "asset-retired", "merge_id": mid})
    _event(connection, site_id=site_id, candidate_id=cid, merge_id=mid, event_type="merged",
           revision=expected_revision + 1, actor=actor, at=now,
           details={"survivor_asset_id": survivor, "retired_asset_id": retired,
                    "reference_counts": full["reference_counts"]})
    return {**_merge_view(connection, site_id, mid, include_references=False), "replayed": False}


def record_references(connection: Any, mid: str, references: list[dict]) -> None:
    for ref in references:
        connection.execute(text(
            "INSERT INTO asset_identity_merge_references (merge_id, reference_kind, reference_id, disposition, "
            "counterpart_id, snapshot_json) VALUES (:mid, :kind, :ref, :disposition, :counterpart, "
            "CAST(:snapshot AS JSONB))"),
            {"mid": mid, "kind": ref["reference_kind"], "ref": ref["reference_id"],
             "disposition": ref["disposition"], "counterpart": ref["counterpart_id"],
             "snapshot": json.dumps(ref["snapshot"], sort_keys=True, default=str)})


def revert(connection: Any, site_id: str, mid: str, *, actor: str, expected_revision: int, reason: object) -> dict:
    cleaned = clean_reason(reason, required=True)
    now = lock_site(connection, site_id)
    if not re.fullmatch(r"adm_[0-9a-f]{32}", mid):
        raise AssetDuplicateError(404, "merge_not_found", "merge not found")
    row = connection.execute(text(
        "SELECT state, revision, candidate_id FROM asset_identity_merges WHERE site_id = :site AND merge_id = :mid "
        "FOR UPDATE"), {"site": site_id, "mid": mid}).mappings().one_or_none()
    if row is None:
        raise AssetDuplicateError(404, "merge_not_found", "merge not found")
    if row["state"] != "merged" or row["revision"] != expected_revision:
        raise AssetDuplicateError(409, "stale_revision", "the merge changed; review it again")
    connection.execute(text(
        "UPDATE asset_identity_merges SET state = 'reverted', revision = revision + 1, reverted_at = :at, "
        "reverted_by = :actor, revert_reason = :reason WHERE merge_id = :mid"),
        {"at": now, "actor": actor, "reason": cleaned, "mid": mid})
    candidate = _candidate(connection, site_id, row["candidate_id"], lock=True)
    # The pair returns to review; a refresh re-evaluates it against current evidence.
    _set_candidate(connection, candidate["candidate_id"], state="open", revision=candidate["revision"] + 1, at=now)
    _event(connection, site_id=site_id, candidate_id=candidate["candidate_id"], merge_id=mid, event_type="reverted",
           revision=candidate["revision"] + 1, actor=actor, at=now, details={"reason": cleaned})
    return _merge_view(connection, site_id, mid, include_references=False)


def review(connection: Any, site_id: str, cid: str, *, actor: str, action: str, expected_revision: int,
           reason: object) -> dict:
    """Dismiss an open candidate (keep separate) or restore a dismissed one."""

    cleaned = clean_reason(reason, required=action == "dismiss")
    now = lock_site(connection, site_id)
    row = _candidate(connection, site_id, cid, lock=True)
    source, target, event = (("open", "dismissed", "dismissed") if action == "dismiss"
                             else ("dismissed", "open", "restored"))
    if row["state"] != source or row["revision"] != expected_revision:
        raise AssetDuplicateError(409, "stale_revision", "the candidate changed; review it again")
    _set_candidate(connection, cid, state=target, revision=expected_revision + 1, at=now,
                   dismissed_reason=cleaned if target == "dismissed" else None)
    _event(connection, site_id=site_id, candidate_id=cid, event_type=event, revision=expected_revision + 1,
           actor=actor, at=now, details={"reason": cleaned} if cleaned else {})
    return list_one(connection, site_id, cid)


def list_one(connection: Any, site_id: str, cid: str) -> dict:
    row = _candidate(connection, site_id, cid)
    return _candidate_view(row, _asset_rows(connection, site_id, (row["asset_a"], row["asset_b"])))


def list_merges(connection: Any, site_id: str, *, asset_id: str | None, limit: int) -> dict:
    if not 1 <= limit <= MAX_PAGE or (asset_id is not None and not 1 <= len(asset_id) <= 160):
        raise AssetDuplicateError(400, "invalid_query", "invalid merge query")
    where = "site_id = :site" + (" AND (survivor_asset_id = :asset OR retired_asset_id = :asset)" if asset_id else "")
    params = {"site": site_id, "asset": asset_id, "limit": limit}
    total = connection.execute(text(f"SELECT COUNT(*) FROM asset_identity_merges WHERE {where}"), params).scalar_one()
    ids = connection.execute(text(f"SELECT merge_id FROM asset_identity_merges WHERE {where} "
                                  "ORDER BY merged_at DESC, merge_id LIMIT :limit"), params).scalars().all()
    return {"site_id": site_id, "total": total,
            "items": [_merge_view(connection, site_id, mid, include_references=False) for mid in ids]}


def merge_detail(connection: Any, site_id: str, mid: str) -> dict:
    if not re.fullmatch(r"adm_[0-9a-f]{32}", mid):
        raise AssetDuplicateError(404, "merge_not_found", "merge not found")
    return _merge_view(connection, site_id, mid)


def list_events(connection: Any, site_id: str, *, limit: int, before: int | None) -> dict:
    if not 1 <= limit <= MAX_PAGE or (before is not None and before < 1):
        raise AssetDuplicateError(400, "invalid_query", "invalid event query")
    rows = connection.execute(text(
        "SELECT * FROM asset_duplicate_events WHERE site_id = :site AND (CAST(:before AS BIGINT) IS NULL OR event_id < CAST(:before AS BIGINT)) "
        "ORDER BY event_id DESC LIMIT :limit"), {"site": site_id, "before": before, "limit": limit}).mappings()
    return {"site_id": site_id, "items": [
        {"event_id": r["event_id"], "candidate_id": r["candidate_id"], "merge_id": r["merge_id"],
         "event_type": r["event_type"], "revision": r["revision"], "actor_id": r["actor_id"],
         "occurred_at": _iso(r["occurred_at"]), "details": r["details_json"]} for r in rows]}
