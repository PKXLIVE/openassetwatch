"""Read the append-only site journal and derive an independent, non-closing adjustment."""
from dataclasses import asdict, replace
from datetime import datetime, timedelta
import json
from uuid import uuid4

from fastapi import HTTPException
from sqlalchemy import text

from . import authoritative_exclusions as rules
from .operator_access import RECENT_AUTHENTICATION
from .exclusion_binding import snapshot


def require(ok, status=409):
    if not ok:
        raise HTTPException(status, "exclusion unavailable")


def load(connection, site, record_id=None):
    records, tests, grants = {}, [], []
    rows = connection.execute(text("""
        SELECT * FROM exclusion_events WHERE site_id=:site
        AND (CAST(:record AS TEXT) IS NULL OR record_id=:record)
        ORDER BY record_id, revision LIMIT 10001
    """), {"site": site, "record": record_id}).mappings().all()
    require(len(rows) <= 10000, 503)
    for row in rows:
        event = snapshot(row["snapshot"])
        at, actor, role = row["recorded_at"], row["actor_id"], row["actor_role"]
        require(event.site_id == site, 503)
        if isinstance(event, rules.ControlTest):
            require((event.test_id, event.tested_by, event.recorded_at, event.tested_at) ==
                    (row["record_id"], actor, at, at) and row["action"] == "tested", 503)
            tests.append(event)
        else:
            require((event.exclusion_id, event.revision, event.actor_id, event.occurred_at, event.event_type) ==
                    (row["record_id"], row["revision"], actor, at, row["action"]), 503)
            records.setdefault(event.exclusion_id, []).append(event)
        # Only attest the action's exact database timestamp. No invented authority between events.
        grants.append(rules.AuthorityGrant(actor, None if role == "administrator" else site, role,
                                           at, at + timedelta(microseconds=1)))
    return records, tests, grants


def append(conn, site, context, command, targets, records, now):
    action = command.action
    current = records.get(command.record_id, [])
    actor = context["operator_id"]
    auth = conn.execute(text("""
        SELECT a.administrator,s.authenticated_at FROM operator_accounts a
        JOIN operator_sessions s ON a.operator_id=s.operator_id
        WHERE a.status='active' AND NOT a.must_change_password AND a.operator_id=:actor
        AND s.session_id=:session AND s.revoked_at IS NULL
        AND s.expires_at>:now AND s.idle_expires_at>:now FOR SHARE OF a,s
    """), dict(actor=actor, session=context["session_id"], now=now)).mappings().one_or_none()
    require(auth and auth["administrator"] == context["administrator"], 403)
    role = "administrator" if auth["administrator"] else conn.execute(text("""
        SELECT role FROM operator_site_grants WHERE site_id=:site AND operator_id=:actor FOR SHARE
    """), dict(site=site, actor=actor)).scalar_one_or_none()
    require(role, 403)
    grant = rules.AuthorityGrant(actor, None if role == "administrator" else site, role, now, None)
    if action in ("requested", "tested"):
        require(not command.record_id and command.expected_revision == 0, 400)
        key = uuid4().hex
        matched = targets.get(command.match_id)
        require(matched is not None, 404)
        subject = rules.ExclusionSubject(matched.component_id, matched.installation_fingerprint)
        if command.kind != "out-of-scope":
            subject = replace(subject, source_id=matched.source_id, advisory_id=matched.advisory_id,
                              advisory_revision=matched.advisory_revision)
        if action == "tested":
            require(command.kind == "tested-control" and len(command.references) == 1, 400)
            require(grant.holds(actor, site, rules.CONTROL_TEST_PERMISSION, now), 403)
            event = rules.ControlTest(key, site, command.control_id, subject, command.outcome, now,
                                      actor, command.references[0], now)
        else:
            require(grant.holds(actor, site, rules.REQUEST_PERMISSION, now), 403)
            event = rules.ExclusionRevision(key, site, 1, action, command.kind, subject, command.justification,
                tuple(command.references), actor, None, None, now, command.expires_at, command.control_test_id,
                actor, now)
    else:
        require(current and len(current) == command.expected_revision)
        # Reserve the last immutable revision for revocation.
        require(action == "revoked" or len(current) < rules.MAX_HISTORY - 1)
        prev = current[-1]
        key = prev.exclusion_id
        require(grant.holds(actor, site, rules.REQUIRED_PERMISSION[prev.kind], now), 403)
        event = replace(prev, occurred_at=now, actor_id=actor, revision=len(current)+1, event_type=action)
        if action != "revoked":
            require(actor != prev.requester_id and timedelta(0) <= now-auth["authenticated_at"] <= RECENT_AUTHENTICATION, 403)
            event = replace(event, approver_id=actor, approved_at=now)
            if action == "renewed":
                require(now < prev.expires_at)
                event = replace(event, expires_at=command.expires_at, evidence_references=tuple(command.references),
                                control_test_id=command.control_test_id)
    if isinstance(event, rules.ExclusionRevision):
        chain = (*current, event)
        require(rules._history_valid(chain) and rules._interval_valid(chain) and rules._evidence_valid(event))
        require(action == "revoked" or event.expires_at > now)
    conn.execute(text("""
        INSERT INTO exclusion_events (site_id,record_id,revision,actor_id,actor_role,recorded_at,action,snapshot)
        VALUES (:site,:key,:rev,:actor,:role,:now,:action,CAST(:payload AS JSONB))
    """), dict(site=site, key=key, rev=len(current)+1, actor=actor, role=role, now=now, action=action,
               payload=json.dumps(asdict(event), default=datetime.isoformat)))
    return key
