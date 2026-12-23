"""EXPERIMENTAL. Site-scoped source retirement: record the decision to stop using a source, refuse and journal its
new data on the authenticated admission paths that call the guard, and keep everything already recorded.

A source is either a canonical ingestion source (``canonical_ingestion_sources``: endpoint agents, passive
sensors, legacy and transitional collectors) or a connector (``site_id``, ``connector_id``, ``tool``). Retiring
one records an append-only journal event. It never closes, suppresses or resolves findings, never deletes or
rewrites evidence, and never revokes credentials: those stay with their own authorities.

Admission authority: ``check_admission`` takes a shared transaction lock on the source and a retirement takes
the exclusive lock, so a retirement waits for admissions already in progress and every admission that starts
after it commits is refused. Callers use READ COMMITTED (the default), so the state read after the lock sees the
latest committed retirement; ``check_admission`` refuses to run under any other isolation level.

Where admission is enforced: connector evidence (``guarded_admission`` with ``connector_receipt_authenticator``)
and canonical ingestion from bound-credential sources (endpoint agents and bound passive sensors), checked inside
the one canonical write transaction after the credential is re-verified. Both authenticate the submitter first,
take the source scope from that verified identity, and journal only authenticated refusals, at most
``MAX_REFUSALS_PER_RETIREMENT`` per retirement. Legacy-collector and transitional ingestion identities are claimed
by the submitter, not authenticated, so they are not checked: retiring one records the decision only, and its
preview says so (``admission_enforcement``).
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
from typing import Annotated, Any, Callable, Literal, TypeVar, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import text

from .connector_contracts import Tool
from .connector_store import PREFIX as CONNECTOR_TOKEN_PREFIX, CredentialRejected
from .sensor_identity import parse_token

MAX_REVISION = 1000
MAX_LISTED = 500
MAX_HISTORY_SHOWN = 50
ROUTE_NAME = re.compile(r"^[a-z0-9][a-z0-9./_-]{0,95}$")
DIGEST = re.compile(r"^[0-9a-f]{64}$")
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
MAX_REFUSALS_PER_RETIREMENT = 1000
EFFECT = {
    "new_data": "refused-and-journaled-where-guarded",
    "historical_evidence": "preserved",
    "findings": "unchanged",
    # OAW does not attribute findings to an individual ingestion source or connector today.
    "finding_attribution": "not-established",
    "credentials": "unchanged",
    # Work dispatch to a retired source is a proposed hook, not enforced here.
    "dispatch": "not-enforced",
}


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class IngestionSource(Strict):
    kind: Literal["ingestion"]
    source_id: str = Field(pattern=r"^src_[0-9a-f]{32}$")


class ConnectorSource(Strict):
    kind: Literal["connector"]
    connector_id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,95}$")
    tool: Tool


Source = Annotated[Union[IngestionSource, ConnectorSource], Field(discriminator="kind")]


class PreviewRequest(Strict):
    source: Source


class ChangeRequest(Strict):
    action: Literal["retire", "reenable"]
    source: Source
    expected_revision: int = Field(ge=0, lt=MAX_REVISION, strict=True)
    reason: str = Field(max_length=2000)
    request_id: str = Field(pattern=r"^[A-Za-z0-9_-]{16,64}$")

    @field_validator("reason")
    @classmethod
    def bounded_reason(cls, value: str) -> str:
        value = value.strip()
        if not 10 <= len(value) <= 500 or CONTROL.search(value):
            raise ValueError("reason must be 10 to 500 characters without control characters")
        return value


class SourceRetirementError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


class SourceRetired(Exception):
    """New data from a retired source. Raised before anything from the submission is written."""

    def __init__(self, site_id: str, source_key: str, revision: int) -> None:
        super().__init__("source retired")
        self.site_id, self.source_key, self.revision = site_id, source_key, revision


def admission_enforcement(descriptor: dict[str, Any]) -> str:
    """Whether new data from this source is refused at admission: only where its identity is authenticated."""
    if descriptor.get("kind") == "connector":
        return "enforced"
    return "enforced" if descriptor.get("authentication_class") == "bound-credential" else "not-wired"


def _unavailable() -> SourceRetirementError:
    return SourceRetirementError(503, "source_retirement_unavailable", "source retirement is unavailable")


def _not_found() -> SourceRetirementError:
    return SourceRetirementError(404, "source_not_found", "source not found")


def source_key(source: IngestionSource | ConnectorSource) -> str:
    if isinstance(source, IngestionSource):
        return f"ingestion:{source.source_id}"
    return f"connector:{source.connector_id}:{source.tool}"


def request_digest(site_id: str, request: ChangeRequest) -> str:
    """What was asked, independent of the attempt identifier."""
    body = [site_id, request.action, source_key(request.source), request.expected_revision, request.reason]
    return hashlib.sha256(json.dumps(body, separators=(",", ":")).encode()).hexdigest()


def available(conn) -> bool:
    return conn.execute(text(
        "SELECT to_regclass('source_retirement_events') IS NOT NULL "
        "AND to_regclass('source_retirement_refusals') IS NOT NULL")).scalar_one()


def _lock(conn, site_id: str, key: str, *, shared: bool) -> None:
    function = "pg_advisory_xact_lock_shared" if shared else "pg_advisory_xact_lock"
    conn.execute(text(f"SELECT {function}(hashtextextended(:lock, 249))"),
                 # Neither a site ID nor a source key can contain "|", so the lock name is unambiguous.
                 {"lock": f"source-retirement|{site_id}|{key}"})


def _iso(value):
    return value.isoformat() if value is not None else None


def resolve(conn, site_id: str, source) -> dict[str, Any]:
    """The source as recorded in this site, or 404. A foreign site's source is never distinguished."""
    key = source_key(source)
    if isinstance(source, IngestionSource):
        row = conn.execute(text("""
            SELECT s.source_type, s.adapter_type, s.authentication_class, s.first_seen_at, s.last_seen_at,
                   (SELECT count(*) FROM canonical_inventory_collections c
                     WHERE c.source_id=s.source_id AND c.site_id=s.site_id) AS records,
                   (SELECT min(c.ingested_at) FROM canonical_inventory_collections c
                     WHERE c.source_id=s.source_id AND c.site_id=s.site_id) AS first_record,
                   (SELECT max(c.ingested_at) FROM canonical_inventory_collections c
                     WHERE c.source_id=s.source_id AND c.site_id=s.site_id) AS last_record
            FROM canonical_ingestion_sources s WHERE s.source_id=:id AND s.site_id=:site
        """), {"id": source.source_id, "site": site_id}).mappings().one_or_none()
        if row is None:
            raise _not_found()
        descriptor = dict(kind="ingestion", source_id=source.source_id, source_key=key,
                          source_type=row["source_type"], adapter_type=row["adapter_type"],
                          authentication_class=row["authentication_class"],
                          first_seen_at=_iso(row["first_seen_at"]), last_seen_at=_iso(row["last_seen_at"]))
    else:
        params = {"site": site_id, "connector": source.connector_id, "tool": source.tool}
        row = conn.execute(text("""
            SELECT count(*) AS total,
                   count(*) FILTER (WHERE revoked_at IS NULL AND expires_at > clock_timestamp()) AS active,
                   (SELECT count(*) FROM connector_evidence e WHERE e.site_id=:site
                     AND e.connector_id=:connector AND e.tool=:tool) AS records,
                   (SELECT min(received_at) FROM connector_evidence e WHERE e.site_id=:site
                     AND e.connector_id=:connector AND e.tool=:tool) AS first_record,
                   (SELECT max(received_at) FROM connector_evidence e WHERE e.site_id=:site
                     AND e.connector_id=:connector AND e.tool=:tool) AS last_record
            FROM connector_credentials WHERE site_id=:site AND connector_id=:connector AND tool=:tool
        """), params).mappings().one()
        if not row["total"]:
            raise _not_found()
        descriptor = dict(kind="connector", connector_id=source.connector_id, tool=source.tool, source_key=key,
                          credentials={"active": row["active"], "total": row["total"]})
    evidence = dict(records=row["records"], first_recorded_at=_iso(row["first_record"]),
                    last_recorded_at=_iso(row["last_record"]))
    return dict(source=descriptor, evidence=evidence)


def _events(conn, site_id: str, key: str) -> list[dict[str, Any]]:
    rows = conn.execute(text("""
        SELECT revision, action, reason, actor_id, recorded_at, request_id FROM source_retirement_events
        WHERE site_id=:site AND source_key=:key ORDER BY revision
    """), {"site": site_id, "key": key}).mappings().all()
    return [_event(row) for row in rows]


def _event(row) -> dict[str, Any]:
    return dict(revision=row["revision"], action=row["action"], reason=row["reason"], actor_id=row["actor_id"],
                recorded_at=_iso(row["recorded_at"]), request_id=row["request_id"])


def _state(events) -> tuple[str, int]:
    if not events:
        return "active", 0
    last = events[-1]
    return ("retired" if last["action"] == "retired" else "active"), last["revision"]


def preview(conn, site_id: str, source) -> dict[str, Any]:
    if not available(conn):
        raise _unavailable()
    found = resolve(conn, site_id, source)
    key = source_key(source)
    events = _events(conn, site_id, key)
    state, revision = _state(events)
    refusals = conn.execute(text("""
        SELECT retirement_revision, route_name, submission_sha256, item_count, refused_at
        FROM source_retirement_refusals WHERE site_id=:site AND source_key=:key
        ORDER BY refusal_id DESC LIMIT :limit
    """), {"site": site_id, "key": key, "limit": MAX_HISTORY_SHOWN}).mappings().all()
    total = conn.execute(text("""
        SELECT count(*) FROM source_retirement_refusals WHERE site_id=:site AND source_key=:key
    """), {"site": site_id, "key": key}).scalar_one()
    capped = state == "retired" and conn.execute(text("""
        SELECT count(*) FROM source_retirement_refusals
        WHERE site_id=:site AND source_key=:key AND retirement_revision=:revision
    """), {"site": site_id, "key": key, "revision": revision}).scalar_one() >= MAX_REFUSALS_PER_RETIREMENT
    effect = dict(EFFECT, admission_enforcement=admission_enforcement(found["source"]))
    return dict(site_id=site_id, **found, state=state, revision=revision, effect=effect,
                history=events[-MAX_HISTORY_SHOWN:], history_total=len(events),
                refusals=[dict(r, refused_at=_iso(r["refused_at"])) for r in refusals], refusals_total=total,
                refusals_capped=capped)


def change(conn, site_id: str, request: ChangeRequest, *, actor_id: str) -> dict[str, Any]:
    """Record one retirement or re-enablement at ``expected_revision``. Replays answer with what was recorded."""
    if not available(conn):
        raise _unavailable()
    key = source_key(request.source)
    digest = request_digest(site_id, request)
    # Canonical ingestion locks the site row, then the source. Take them in the same order: this change's event
    # insert needs the site row (its foreign key), which an ingestion holding the source lock would otherwise block.
    conn.execute(text("SELECT 1 FROM sites WHERE site_id=:site FOR KEY SHARE"), {"site": site_id})
    _lock(conn, site_id, key, shared=False)
    prior = conn.execute(text("""
        SELECT source_key, revision, action, reason, actor_id, recorded_at, request_id, request_sha256
        FROM source_retirement_events WHERE site_id=:site AND request_id=:request
    """), {"site": site_id, "request": request.request_id}).mappings().one_or_none()
    if prior is not None:
        if prior["request_sha256"] != digest or prior["source_key"] != key:
            raise SourceRetirementError(409, "request_conflict", "the request identifier was used for another change")
        resolve(conn, site_id, request.source)
        current = _state(_events(conn, site_id, key))
        return dict(site_id=site_id, source_key=key, state=current[0], revision=current[1], replayed=True,
                    event=_event(prior))
    resolve(conn, site_id, request.source)
    state, revision = _state(_events(conn, site_id, key))
    if revision != request.expected_revision:
        raise SourceRetirementError(409, "revision_conflict", "the source changed; preview it again")
    if (state == "retired") == (request.action == "retire"):
        raise SourceRetirementError(409, "state_conflict", f"the source is already {state}")
    if revision + 1 > MAX_REVISION:
        raise SourceRetirementError(409, "history_full", "this source has no revisions left")
    row = conn.execute(text("""
        INSERT INTO source_retirement_events
            (site_id, source_key, revision, action, reason, actor_id, actor_role, request_id, request_sha256,
             recorded_at)
        VALUES (:site, :key, :revision, :action, :reason, :actor, 'administrator', :request, :digest,
                clock_timestamp())
        RETURNING revision, action, reason, actor_id, recorded_at, request_id
    """), dict(site=site_id, key=key, revision=revision + 1, reason=request.reason, actor=actor_id,
               action="retired" if request.action == "retire" else "reenabled", request=request.request_id,
               digest=digest)).mappings().one()
    event = _event(row)
    return dict(site_id=site_id, source_key=key, state=_state([event])[0], revision=event["revision"],
                replayed=False, event=event)


def list_sources(conn, site_id: str) -> dict[str, Any]:
    """Every source with a retirement history in this site, newest change first."""
    if not available(conn):
        raise _unavailable()
    if conn.execute(text("SELECT 1 FROM sites WHERE site_id=:site"), {"site": site_id}).first() is None:
        raise SourceRetirementError(404, "site_not_found", "site not found")
    rows = conn.execute(text("""
        SELECT DISTINCT ON (e.source_key) e.source_key, e.revision, e.action, e.recorded_at,
               (SELECT count(*) FROM source_retirement_refusals r
                 WHERE r.site_id=e.site_id AND r.source_key=e.source_key) AS refused_submissions,
               (SELECT count(*) FROM source_retirement_refusals r WHERE r.site_id=e.site_id
                 AND r.source_key=e.source_key AND r.retirement_revision=e.revision) AS current_refusals
        FROM source_retirement_events e WHERE e.site_id=:site
        ORDER BY e.source_key, e.revision DESC
    """), {"site": site_id}).mappings().all()
    # Past the per-retirement bound, refusals are neither stored nor counted; say so rather than undercount.
    items = sorted((dict(source_key=r["source_key"], state="retired" if r["action"] == "retired" else "active",
                         revision=r["revision"], changed_at=_iso(r["recorded_at"]),
                         refused_submissions=r["refused_submissions"],
                         refusals_capped=r["action"] == "retired"
                         and r["current_refusals"] >= MAX_REFUSALS_PER_RETIREMENT) for r in rows),
                   key=lambda item: (item["changed_at"], item["source_key"]), reverse=True)
    return dict(site_id=site_id, items=items[:MAX_LISTED], truncated=len(items) > MAX_LISTED)


def check_admission(conn, site_id: str, source) -> None:
    """Raise ``SourceRetired`` for a retired source; hold the source until commit. Call only with a verified scope."""
    if not available(conn):
        raise _unavailable()
    # Under a snapshot isolation level the state below could predate a retirement this admission waited for.
    if conn.execute(text("SELECT current_setting('transaction_isolation')")).scalar_one() != "read committed":
        raise RuntimeError("source admission must run under READ COMMITTED")
    key = source_key(source)
    _lock(conn, site_id, key, shared=True)
    row = conn.execute(text("""
        SELECT revision, action FROM source_retirement_events WHERE site_id=:site AND source_key=:key
        ORDER BY revision DESC LIMIT 1
    """), {"site": site_id, "key": key}).mappings().one_or_none()
    if row is not None and row["action"] == "retired":
        raise SourceRetired(site_id, key, row["revision"])


def connector_authenticator(token: str) -> Callable[[Any], tuple[str, ConnectorSource]]:
    """Verify the connector credential and return the scope it was issued for.

    Read-only against ``connector_credentials``; the row stays share-locked until the admission commits, so a
    concurrent revocation waits for it, exactly as the existing admission does.
    """
    def authenticate(conn) -> tuple[str, ConnectorSource]:
        parsed = parse_token(token, CONNECTOR_TOKEN_PREFIX)
        if not parsed:
            raise CredentialRejected()
        lookup, digest = parsed
        row = conn.execute(text("""
            SELECT token_digest, site_id, connector_id, tool FROM connector_credentials WHERE lookup_id=:lookup
              AND revoked_at IS NULL AND expires_at > clock_timestamp()
            FOR SHARE
        """), {"lookup": lookup}).mappings().one_or_none()
        if not secrets.compare_digest((row or {}).get("token_digest") or "0" * 64, digest) or row is None:
            raise CredentialRejected()
        return row["site_id"], ConnectorSource(kind="connector", connector_id=row["connector_id"], tool=row["tool"])

    return authenticate


def connector_receipt_authenticator(token: str, receipt) -> Callable[[Any], tuple[str, ConnectorSource]]:
    """The credential's verified scope, only when the receipt claims exactly that scope.

    A receipt for another site, connector or tool is refused like a bad credential, before any retirement check, so a
    mismatched caller never learns whether some source is retired and never grows the journal.
    """
    verify = connector_authenticator(token)

    def authenticate(conn) -> tuple[str, ConnectorSource]:
        site_id, source = verify(conn)
        if (site_id, source.connector_id, source.tool) != (receipt.site_id, receipt.connector_id, receipt.tool):
            raise CredentialRejected()
        return site_id, source

    return authenticate


def connector_submission_digest(receipt) -> str:
    """The receipt digest the connector evidence store records, so a refusal names the same submission."""
    encoded = json.dumps(receipt.model_dump(mode="json", exclude_none=True), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode()).hexdigest()


def journal_refusal(conn, refused: SourceRetired, *, route_name: str, submission_sha256: str,
                    item_count: int) -> bool:
    """Record a refused submission once per retirement, at most ``MAX_REFUSALS_PER_RETIREMENT`` entries.

    Returns whether this call added the entry. Journal writers for one source are serialized so the bound holds.
    """
    _lock(conn, refused.site_id, "journal|" + refused.source_key, shared=False)
    return conn.execute(text("""
        INSERT INTO source_retirement_refusals
            (site_id, source_key, retirement_revision, route_name, submission_sha256, item_count, refused_at)
        SELECT :site, :key, :revision, :route, :digest, :count, clock_timestamp()
        WHERE (SELECT count(*) FROM source_retirement_refusals WHERE site_id=:site AND source_key=:key
               AND retirement_revision=:revision) < :cap
        ON CONFLICT (site_id, source_key, retirement_revision, submission_sha256) DO NOTHING
        RETURNING refusal_id
    """), dict(site=refused.site_id, key=refused.source_key, revision=refused.revision, route=route_name,
               digest=submission_sha256, count=item_count, cap=MAX_REFUSALS_PER_RETIREMENT)).scalar_one_or_none() is not None


T = TypeVar("T")


def guarded_admission(engine, *, authenticate: Callable[[Any], tuple[str, Any]], route_name: str,
                      submission_sha256: str, item_count: int, work: Callable[[Any], T]) -> T:
    """Run ``work`` only for an authenticated submitter whose source is not retired, in one transaction.

    ``authenticate`` runs first and returns the verified ``(site_id, source)``; its refusal propagates and journals
    nothing, so unauthenticated callers can neither grow the journal nor learn that a source is retired. A retired
    source rolls the admission back, so nothing from the submission is written, then the refusal is journaled in
    its own transaction and ``SourceRetired`` is re-raised for the caller to answer.
    """
    if (not isinstance(route_name, str) or not ROUTE_NAME.fullmatch(route_name)
            or not isinstance(submission_sha256, str) or not DIGEST.fullmatch(submission_sha256)
            or type(item_count) is not int or not 0 <= item_count <= 10_000_000):
        raise ValueError("invalid refusal details")
    try:
        with engine.begin() as conn:
            site_id, source = authenticate(conn)
            check_admission(conn, site_id, source)
            return work(conn)
    except SourceRetired as refused:
        with engine.begin() as conn:
            journal_refusal(conn, refused, route_name=route_name, submission_sha256=submission_sha256,
                            item_count=item_count)
        raise
