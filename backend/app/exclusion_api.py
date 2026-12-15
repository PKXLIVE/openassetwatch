"""Site-scoped match projection. No finding writes or collection changes."""
from dataclasses import asdict
from datetime import datetime
from typing import Literal

from fastapi import HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, OperationalError

from . import authoritative_exclusions as rules
from . import database
from .exclusion_binding import target
from .exclusion_journal import append, load, require
from .operator_access_api import operator_site_done, operator_site_post, operator_site_reconfirm
from .vulnerability_store import SqlVulnerabilityStore


class Command(BaseModel):
    model_config = ConfigDict(extra="forbid", str_max_length=2000)
    action: Literal["evaluation", "history", "requested", "approved", "renewed", "revoked", "tested"]
    kind: Literal["out-of-scope", "risk-acceptance", "tested-control"] | None = None
    match_id: str | None = None
    record_id: str | None = None
    expected_revision: int = Field(ge=0, le=499, strict=True)
    justification: str | None = None
    expires_at: datetime | None = None
    references: list[str] = Field(default_factory=list, max_length=20)
    control_test_id: str | None = None
    control_id: str | None = None
    outcome: Literal["effective", "ineffective", "inconclusive"] | None = None


def evaluate(conn, site, ctx, command):
    require(conn.execute(text("SELECT site_id FROM sites WHERE site_id=:site FOR UPDATE"),
                         {"site": site}).scalar_one_or_none(), 404)
    now = conn.execute(text("SELECT clock_timestamp()")).scalar_one()
    # Safety events must still be writable if the site-wide projection is full.
    key = None
    if command.action == "revoked":
        require(bool(command.record_id), 400)
        history, _, _ = load(conn, site, command.record_id)
        key = append(conn, site, ctx, command, {}, history, now)
    elif command.action == "tested" and command.outcome in ("ineffective", "inconclusive"):
        require(bool(command.match_id), 400)
        selected = SqlVulnerabilityStore().list_matches(
            site_id=site, authorized_sites=(site,), match_status="affected",
            match_ids=(command.match_id,), connection=conn)
        require(len(selected["items"]) == 1 and selected["items"][0]["site_id"] == site, 404)
        row = selected["items"][0]
        key = append(conn, site, ctx, command, {row["match_id"]: target(row)}, {}, now)
    if key is not None:
        size = conn.execute(text("""
            SELECT COUNT(*) FROM (SELECT 1 FROM exclusion_events
            WHERE site_id=:site LIMIT 10001) AS bounded
        """), {"site": site}).scalar_one()
        if size > rules.MAX_GRANTS:
            return dict(site_id=site, record_id=key, projection=None, status="recorded-projection-unavailable")
    records, tests, grants = load(conn, site, command.record_id if command.action == "history" else None)
    if command.action == "history":
        if command.record_id:
            require(command.record_id in records, 404)
            return dict(site_id=site, events=[asdict(ev) for ev in records[command.record_id]])
        return dict(site_id=site, current=[asdict(events[-1]) for events in records.values()],
                    tests=[asdict(t) for t in tests])
    items = {}
    store = SqlVulnerabilityStore()
    total = None
    while total is None or len(items) < total:
        page = store.list_matches(site_id=site, authorized_sites=(site,), match_status="affected",
                                  limit=200, offset=len(items), connection=conn)
        if total is None:
            total = page["total"]
            if total > rules.MAX_TARGETS and key is not None:
                return dict(site_id=site, record_id=key, projection=None, status="recorded-projection-unavailable")
            require(0 <= total <= rules.MAX_TARGETS, 503)
        require(page["total"] == total and len(page["items"]) == min(200, total-len(items)), 503)
        for row in page["items"]:
            require(row["site_id"] == site and row["match_id"] not in items, 503)
            items[row["match_id"]] = target(row)
    if command.action != "evaluation" and key is None:
        require(len(grants) < 10000)
        key = append(conn, site, ctx, command, items, records, now)
        records, tests, grants = load(conn, site)
    projection = rules.evaluate_site_exclusions(
        site, [t for t in items.values() if t], [rules.Exclusion(v[-1], tuple(v)) for v in records.values()],
        tests, grants, as_of=now)
    if command.action in ("approved", "renewed"):
        require(any(a["exclusion_id"] == key for t in projection["targets"] for a in t["applied"]))
    uncertain = [k for k, t in items.items() if not t]
    return dict(site_id=site, record_id=key, gross_affected_matches=len(items),
                unadjustable_matches=uncertain, projection=projection,
                adjusted_affected_matches=projection["totals"]["adjusted"]+len(uncertain))


def current_adjustments(site, matches, as_of):
    """Recheck the exact evidence in one snapshot. Return only public decision facts."""
    if not matches:
        return {}
    try:
        store = SqlVulnerabilityStore()
        with database.get_engine().execution_options(isolation_level="REPEATABLE READ").begin() as conn:
            records, tests, grants = load(conn, site)
            targets = []
            keys = sorted(matches)
            for start in range(0, len(keys), 200):
                batch = keys[start:start + 200]
                page = store.list_matches(site_id=site, authorized_sites=(site,), match_ids=batch,
                                          match_status="affected", limit=200, connection=conn)
                for row in page["items"]:
                    key = row["match_id"]
                    if key not in batch or row["site_id"] != site:
                        return {}
                    identity = target(row)
                    if identity is not None and identity == target(matches[key]):
                        targets.append(identity)
            result = rules.evaluate_site_exclusions(
                site, targets, [rules.Exclusion(v[-1], tuple(v)) for v in records.values()],
                tests, grants, as_of=as_of)
    except (rules.ExclusionInputError, HTTPException):
        return {}
    views = {}
    for entry in result["targets"]:
        primary = next((a for a in entry["applied"] if a["exclusion_id"] == entry["primary_exclusion_id"]), None)
        view = dict(outcome=entry["outcome"], evaluated_at=as_of.isoformat())
        if primary:
            view.update(record_id=primary["exclusion_id"], revision=str(primary["revision"]),
                        effective_from=primary["effective_from"], expires_at=primary["expires_at"])
        views[entry["target_id"]] = view
    return views


def exclusions(site_id: str, request: Request, response: Response, command: Command):
    ctx = operator_site_post(request, "decisions.read", site_id)
    for perm in ("inventory.read", "findings.read"):
        operator_site_reconfirm(request, ctx, perm)
    try:
        with database.get_engine().execution_options(isolation_level="SERIALIZABLE").begin() as conn:
            result = evaluate(conn, site_id, ctx, command)
            for perm in ("inventory.read", "findings.read", "decisions.read"):
                operator_site_reconfirm(request, ctx, perm)
    except rules.ExclusionInputError:
        raise HTTPException(400, "invalid exclusion") from None
    except OperationalError as exc:
        # A serializable write lost its snapshot. Never replay a user decision.
        if getattr(exc.orig, "pgcode", None) != "40001":
            raise
        raise HTTPException(409, "revision conflict") from None
    except IntegrityError:
        raise HTTPException(409, "revision conflict") from None
    operator_site_done(ctx)
    response.headers["Cache-Control"] = "private, no-store"
    return result
