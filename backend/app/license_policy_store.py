"""Site-bound license policy revisions, evaluations and findings in PostgreSQL.

EXPERIMENTAL. Every operation runs in one transaction under a per-site advisory
lock and calls ``authorize(conn)`` on that same transaction: once as soon as the
site lock is held and again immediately before commit. ``hold_operator_authority``
is the authorizer: it rechecks the operator's account, session, site and grant and
keeps them row-locked until commit, so a revocation either commits first and the
operation is refused with nothing written, or waits until the operation commits.
Evidence is read only from protected SBOM declarations. No operation closes a
finding automatically.
"""

from __future__ import annotations

import hashlib
import json
from datetime import timedelta
from typing import Any, Callable

from sqlalchemy import text

from .license_policy import (PolicyError, Rules, evaluate_declarations, evidence_fingerprint,
                             rules_from_canonical)
from .operator_access import SITE_ROLES, global_permissions, site_permissions
from .sbom_import import normalize_sbom

MAX_DECLARATIONS = 256
MAX_LISTED_FINDINGS = 500


class LicensePolicyConflict(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


class LicensePolicyNotFound(Exception):
    pass


class LicensePolicyUnauthorized(Exception):
    """The operator no longer holds the authority the operation was admitted with.

    ``reason`` is one of ``session``, ``site``, ``permission`` or ``recent_authentication``.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


Authorize = Callable[[Any], None]


def hold_operator_authority(conn, *, operator_id: str, session_id: str, administrator: bool, site_id: str,
                            permission: str, recent_authentication: timedelta | None = None) -> None:
    """Recheck on ``conn`` that this exact session still holds ``permission`` on ``site_id`` with the same
    administrator standing, and hold the rows that say so until the transaction ends.

    Every revocation (session revocation, account disable, password reset, administrator change and site
    grant change) first locks the operator's account row FOR UPDATE and then changes the session, grant or
    flag. FOR SHARE on the account, session and grant therefore makes a revocation wait for this commit,
    and a revocation that committed earlier is seen here (READ COMMITTED re-reads a row it waited on).
    """
    auth = conn.execute(text("""
        SELECT s.authenticated_at, clock_timestamp() AS now
        FROM operator_accounts a JOIN operator_sessions s ON s.operator_id = a.operator_id
        WHERE a.operator_id = :operator AND s.session_id = :session AND a.administrator = :administrator
          AND a.status = 'active' AND NOT a.must_change_password AND s.revoked_at IS NULL
          AND LEAST(s.expires_at, s.idle_expires_at) > clock_timestamp()
        FOR SHARE OF a, s"""), {"operator": operator_id, "session": session_id,
                                "administrator": bool(administrator)}).mappings().one_or_none()
    if auth is None:
        raise LicensePolicyUnauthorized("session")
    if conn.execute(text("SELECT 1 FROM sites WHERE site_id = :site FOR KEY SHARE"),
                    {"site": site_id}).first() is None:
        raise LicensePolicyUnauthorized("site")
    if administrator:
        allowed = permission in global_permissions(True)
    else:
        role = conn.execute(text("SELECT role FROM operator_site_grants WHERE operator_id = :operator "
                                 "AND site_id = :site FOR SHARE"),
                            {"operator": operator_id, "site": site_id}).scalar_one_or_none()
        if role is None:
            raise LicensePolicyUnauthorized("site")
        allowed = role in SITE_ROLES and permission in site_permissions(role)
    if not allowed:
        raise LicensePolicyUnauthorized("permission")
    if recent_authentication is not None and auth["now"] - auth["authenticated_at"] > recent_authentication:
        raise LicensePolicyUnauthorized("recent_authentication")


def _engine():
    from .database import get_engine

    # hold_operator_authority relies on READ COMMITTED re-reading a row it waited on; pin it as the operator
    # access store does rather than inherit the server default.
    return get_engine().execution_options(isolation_level="READ COMMITTED")


def _lock(conn, site_id: str) -> None:
    conn.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                 {"key": f"oaw.license-policy:{site_id}"})


def _iso(value):
    return value.isoformat() if value is not None else None


def _revision_view(row) -> dict[str, Any] | None:
    if row is None:
        return None
    rules = json.loads(row["rules"])
    return dict(site_id=row["site_id"], revision=row["revision"], state=row["state"],
                rules={"deny": rules["deny"], "allow": rules["allow"]}, digest=row["digest"],
                proposed_at=_iso(row["proposed_at"]), decided_at=_iso(row["decided_at"]),
                decision_reason=row["decision_reason"])


_REVISION_COLUMNS = "site_id, revision, state, rules, digest, proposed_at, decided_at, decision_reason"


def read_policy(site_id: str) -> dict[str, Any]:
    with _engine().connect() as conn:
        rows = conn.execute(text(f"SELECT {_REVISION_COLUMNS} FROM license_policy_revisions "
                                 "WHERE site_id=:site AND state IN ('approved','proposed')"),
                            {"site": site_id}).mappings().all()
        # A new proposal must name this, including rejected and superseded revisions.
        latest = conn.execute(text("SELECT COALESCE(max(revision), 0) FROM license_policy_revisions "
                                   "WHERE site_id=:site"), {"site": site_id}).scalar_one()
    by_state = {row["state"]: row for row in rows}
    return dict(site_id=site_id, latest_revision=latest, approved=_revision_view(by_state.get("approved")),
                proposed=_revision_view(by_state.get("proposed")))


def propose_policy(site_id: str, rules: Rules, *, expected_revision: int, actor: str,
                   authorize: Authorize) -> dict[str, Any]:
    with _engine().begin() as conn:
        _lock(conn, site_id)
        authorize(conn)
        latest = conn.execute(text("SELECT COALESCE(max(revision), 0) FROM license_policy_revisions "
                                   "WHERE site_id=:site"), {"site": site_id}).scalar_one()
        if latest != expected_revision:
            raise LicensePolicyConflict("revision_conflict", "the policy changed; reload and retry")
        conn.execute(text("UPDATE license_policy_revisions SET state='superseded', decided_by=:actor, "
                          "decided_at=now() WHERE site_id=:site AND state='proposed'"),
                     {"site": site_id, "actor": actor})
        row = conn.execute(text(f"""INSERT INTO license_policy_revisions(site_id, revision, state, rules, digest,
                proposed_by) VALUES (:site, :revision, 'proposed', :rules, :digest, :actor)
                RETURNING {_REVISION_COLUMNS}"""),
                           {"site": site_id, "revision": latest + 1, "rules": rules.canonical,
                            "digest": rules.digest, "actor": actor}).mappings().one()
        authorize(conn)
        return _revision_view(row)


def decide_policy(site_id: str, revision: int, *, digest: str, approve: bool, actor: str,
                  reason: str | None, authorize: Authorize) -> dict[str, Any]:
    """Approve or reject exactly the reviewed proposal. Approval supersedes the previous policy."""
    with _engine().begin() as conn:
        _lock(conn, site_id)
        authorize(conn)
        row = conn.execute(text(f"SELECT {_REVISION_COLUMNS} FROM license_policy_revisions "
                                "WHERE site_id=:site AND revision=:revision FOR UPDATE"),
                           {"site": site_id, "revision": revision}).mappings().one_or_none()
        if row is None:
            raise LicensePolicyNotFound
        if row["state"] != "proposed":
            raise LicensePolicyConflict("not_proposed", "this revision is no longer awaiting review")
        if row["digest"] != digest:
            raise LicensePolicyConflict("digest_mismatch", "the reviewed rules do not match this revision")
        try:
            rules_from_canonical(row["rules"], row["digest"])
        except PolicyError:
            raise LicensePolicyConflict("policy_integrity", "stored policy rules failed verification") from None
        if approve:
            conn.execute(text("UPDATE license_policy_revisions SET state='superseded' "
                              "WHERE site_id=:site AND state='approved'"), {"site": site_id})
        updated = conn.execute(text(f"""UPDATE license_policy_revisions SET state=:state, decided_by=:actor,
                decided_at=now(), decision_reason=:reason WHERE site_id=:site AND revision=:revision
                RETURNING {_REVISION_COLUMNS}"""),
                               {"site": site_id, "revision": revision, "actor": actor, "reason": reason,
                                "state": "approved" if approve else "rejected"}).mappings().one()
        authorize(conn)
        return _revision_view(updated)


def _declarations(conn, site_id: str) -> list[dict[str, Any]]:
    """The current (latest event) declaration of each asset artifact on the site, without payloads."""
    rows = conn.execute(text("""
        SELECT DISTINCT ON (e.asset_key, e.artifact) e.site_id, e.asset_key, a.asset_id, e.artifact,
               e.generation, e.digest
        FROM sbom_events AS e
        JOIN control_tower_assets AS a ON a.site_id=e.site_id AND a.asset_key=e.asset_key
        WHERE e.site_id=:site AND a.asset_id IS NOT NULL
        ORDER BY e.asset_key, e.artifact, e.generation DESC
        LIMIT :limit"""), {"site": site_id, "limit": MAX_DECLARATIONS + 1}).mappings().all()
    if len(rows) > MAX_DECLARATIONS:
        raise OverflowError("license evaluation declaration limit exceeded")
    return [dict(row) for row in rows]


def _approved_rules(conn, site_id: str) -> tuple[int, Rules]:
    row = conn.execute(text("SELECT revision, rules, digest FROM license_policy_revisions "
                            "WHERE site_id=:site AND state='approved'"), {"site": site_id}).mappings().one_or_none()
    if row is None:
        raise LicensePolicyConflict("no_approved_policy", "no reviewed license policy is approved for this site")
    try:
        return row["revision"], rules_from_canonical(row["rules"], row["digest"])
    except PolicyError:
        raise LicensePolicyConflict("policy_integrity", "stored policy rules failed verification") from None


def _event(conn, site_id, key, action, policy_revision, actor):
    conn.execute(text("""INSERT INTO license_policy_finding_events(site_id, finding_key, action, policy_revision,
            operator_id) VALUES (:site, :key, :action, :policy, :actor)"""),
                 {"site": site_id, "key": key, "action": action, "policy": policy_revision, "actor": actor})


def evaluate_site(site_id: str, *, actor: str, authorize: Authorize) -> dict[str, Any]:
    """Reconcile findings with the approved policy and current declarations. Never closes a finding."""
    counts = dict(opened=0, reopened=0, updated=0, not_current=0, unchanged=0)
    with _engine().begin() as conn:
        _lock(conn, site_id)
        authorize(conn)
        policy_revision, rules = _approved_rules(conn, site_id)
        declarations = _declarations(conn, site_id)
        items = []
        try:
            # One payload at a time: only the normalized graph is kept.
            for row in declarations:
                data = conn.execute(text("SELECT payload FROM sbom_declarations WHERE site_id=:site_id "
                                         "AND asset_key=:asset_key AND artifact=:artifact AND digest=:digest"),
                                    row).scalar_one()
                data = bytes(data)
                if hashlib.sha256(data).hexdigest() != row["digest"]:
                    raise ValueError("declaration digest mismatch")
                graph = normalize_sbom(data, site_id=site_id)
                del data
                if graph.artifact_sha256 != row["artifact"]:
                    raise ValueError("declaration artifact mismatch")
                items.append((row, graph))
            result = evaluate_declarations(items, rules, include_components=False)
        except ValueError:
            raise LicensePolicyConflict("evidence_integrity", "a stored declaration failed verification") from None
        existing = {row["finding_key"]: row for row in conn.execute(text(
            "SELECT finding_key, status, evidence_state, evidence FROM license_policy_findings "
            "WHERE site_id=:site FOR UPDATE"), {"site": site_id}).mappings().all()}
        for key, finding in sorted(result.findings.items()):
            evidence = json.dumps(dict(versions=finding["versions"], evidence=finding["evidence"]),
                                  sort_keys=True, separators=(",", ":"))
            params = {"site": site_id, "key": key, "evidence": evidence, "policy": policy_revision,
                      "asset_id": finding["asset_id"]}
            current = existing.get(key)
            if current is None:
                conn.execute(text("""INSERT INTO license_policy_findings(site_id, finding_key, asset_key, asset_id,
                        component, denied_licenses, status, evidence_state, evidence, first_policy_revision,
                        last_policy_revision) VALUES (:site, :key, :asset_key, :asset_id, :component, :denied,
                        'open', 'current', :evidence, :policy, :policy)"""),
                             dict(params, asset_key=finding["asset_key"], component=finding["component"],
                                  denied=json.dumps(list(finding["denied_licenses"]))))
                _event(conn, site_id, key, "opened", policy_revision, actor)
                counts["opened"] += 1
                continue
            if current["status"] == "closed":
                action, counter = "reopened", "reopened"
            elif current["evidence_state"] == "not_current":
                action, counter = "current", "updated"
            elif current["evidence"] != evidence:
                action, counter = "evidence_changed", "updated"
            else:
                counts["unchanged"] += 1
                continue
            conn.execute(text("""UPDATE license_policy_findings SET status='open', evidence_state='current',
                    evidence=:evidence, asset_id=:asset_id, last_policy_revision=:policy, updated_at=now(),
                    closed_by=NULL, closed_at=NULL, close_reason=NULL, revision=revision+1
                    WHERE site_id=:site AND finding_key=:key"""), params)
            _event(conn, site_id, key, action, policy_revision, actor)
            counts[counter] += 1
        for key, current in sorted(existing.items()):
            if key in result.findings or current["status"] != "open" or current["evidence_state"] != "current":
                continue
            conn.execute(text("""UPDATE license_policy_findings SET evidence_state='not_current',
                    last_policy_revision=:policy, updated_at=now(), revision=revision+1
                    WHERE site_id=:site AND finding_key=:key"""),
                         {"site": site_id, "key": key, "policy": policy_revision})
            _event(conn, site_id, key, "not_current", policy_revision, actor)
            counts["not_current"] += 1
        fingerprint = evidence_fingerprint(declarations)
        conn.execute(text("""INSERT INTO license_policy_evaluations(site_id, policy_revision, evidence_fingerprint,
                declarations, operator_id) VALUES (:site, :policy, :fingerprint, :count, :actor)"""),
                     {"site": site_id, "policy": policy_revision, "fingerprint": fingerprint,
                      "count": len(declarations), "actor": actor})
        authorize(conn)
    return dict(counts, site_id=site_id, policy_revision=policy_revision, evidence_fingerprint=fingerprint,
                declarations=len(declarations), verdicts=result.verdicts)


_FINDING_COLUMNS = """site_id, finding_key, asset_id, component, denied_licenses, status, evidence_state, evidence,
    revision, first_policy_revision, last_policy_revision, first_seen_at, updated_at, closed_at, close_reason"""


def _finding_view(row) -> dict[str, Any]:
    evidence = json.loads(row["evidence"])
    return dict(site_id=row["site_id"], finding_key=row["finding_key"], asset_id=row["asset_id"],
                component=row["component"], denied_licenses=json.loads(row["denied_licenses"]),
                status=row["status"], evidence_state=row["evidence_state"], revision=row["revision"],
                versions=evidence["versions"], evidence=evidence["evidence"],
                first_policy_revision=row["first_policy_revision"], last_policy_revision=row["last_policy_revision"],
                first_seen_at=_iso(row["first_seen_at"]), updated_at=_iso(row["updated_at"]),
                closed_at=_iso(row["closed_at"]), close_reason=row["close_reason"])


def list_findings(site_id: str) -> dict[str, Any]:
    with _engine().connect() as conn:
        rows = conn.execute(text(f"SELECT {_FINDING_COLUMNS} FROM license_policy_findings WHERE site_id=:site "
                                 "ORDER BY first_seen_at, finding_key LIMIT :limit"),
                            {"site": site_id, "limit": MAX_LISTED_FINDINGS + 1}).mappings().all()
    return dict(site_id=site_id, findings=[_finding_view(r) for r in rows[:MAX_LISTED_FINDINGS]],
                more=len(rows) > MAX_LISTED_FINDINGS)


def close_finding(site_id: str, finding_key: str, *, expected_revision: int, reason: str, actor: str,
                  authorize: Authorize) -> dict[str, Any]:
    """Explicit closure, allowed only when the latest evaluation used the approved policy and the current
    declarations and no longer found the denied license set."""
    with _engine().begin() as conn:
        _lock(conn, site_id)
        authorize(conn)
        row = conn.execute(text("SELECT status, evidence_state, revision FROM license_policy_findings "
                                "WHERE site_id=:site AND finding_key=:key FOR UPDATE"),
                           {"site": site_id, "key": finding_key}).mappings().one_or_none()
        if row is None:
            raise LicensePolicyNotFound
        if row["status"] != "open":
            raise LicensePolicyConflict("not_open", "this finding is not open")
        if row["revision"] != expected_revision:
            raise LicensePolicyConflict("revision_conflict", "the finding changed; reload and retry")
        if row["evidence_state"] == "current":
            raise LicensePolicyConflict("denied_in_current_evidence",
                                        "current declarations still contain the denied license set")
        policy_revision, _ = _approved_rules(conn, site_id)
        # Declaration imports lock the asset row FOR UPDATE; holding a share lock until commit means no import can
        # change the evidence between the freshness check below and this closure.
        conn.execute(text("SELECT 1 FROM control_tower_assets WHERE site_id=:site FOR SHARE"), {"site": site_id})
        latest = conn.execute(text("SELECT policy_revision, evidence_fingerprint FROM license_policy_evaluations "
                                   "WHERE site_id=:site ORDER BY evaluation_id DESC LIMIT 1"),
                              {"site": site_id}).mappings().one_or_none()
        if (latest is None or latest["policy_revision"] != policy_revision
                or latest["evidence_fingerprint"] != evidence_fingerprint(_declarations(conn, site_id))):
            raise LicensePolicyConflict("evaluation_stale", "evaluate the current policy and declarations first")
        updated = conn.execute(text(f"""UPDATE license_policy_findings SET status='closed', closed_by=:actor,
                closed_at=now(), close_reason=:reason, updated_at=now(), revision=revision+1
                WHERE site_id=:site AND finding_key=:key RETURNING {_FINDING_COLUMNS}"""),
                               {"site": site_id, "key": finding_key, "actor": actor,
                                "reason": reason}).mappings().one()
        _event(conn, site_id, finding_key, "closed", policy_revision, actor)
        authorize(conn)
        return _finding_view(updated)
