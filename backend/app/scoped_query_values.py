"""Scoped value completion for typed findings and inventory filters.

EXPERIMENTAL. The application mounts this router's one route flat in
``main.py``, with the protected-read marker so every answer is no-store. The
workbench findings and inventory asset lists offer it for their typed filters.
``parse_inventory_list_filters`` gives ``GET /api/v1/control-tower/assets``
the same inventory filters and bounds, so a count equals that list's length
under the same filters. Not yet operationally validated.

``GET /api/v1/scoped-query-values`` answers "which values does this field
have, and how many rows have each" for one allowlisted field of one
allowlisted entity, under the caller's other typed filters, counted only in
the sites the caller may read now. A filter box uses it to suggest values.

Rules:

- **Allowlist only.** Entities, fields and filters come from fixed tables in
  this module. Column names in SQL come only from those tables; caller text is
  always a bound parameter. There is no free query text, no ordering choice and
  no caller-provided authorization: every parameter outside the allowlist is
  refused.
- **Same scope as the list.** Findings are counted exactly as
  ``GET /api/v1/findings`` lists them (site grants plus the operational
  admission rule); inventory exactly as ``GET /api/v1/control-tower/assets``
  lists it (site grants plus verified site authority for non-administrators).
  A foreign or unknown site answers like a site with no rows.
- **Current grants in the same transaction.** The route gate authorizes the
  session; then one read-only REPEATABLE READ transaction re-proves the
  session and reads the operator's grants from the same snapshot as the counts.
  The effective scope is the intersection of both, so a grant revoked before
  the snapshot never contributes to an answer.
- **Nothing is kept between requests.** No answer is cached; a revocation
  applies to the next identical request.
- **Bounded.** At most ``MAX_VALUES`` values of 1 to ``MAX_VALUE_LENGTH``
  characters with no control characters (other stored values are counted in
  ``matched_total`` but never offered), a prefix of at most ``MAX_PREFIX`` characters, a budget of
  ``BUDGET_MS`` for each of the (at most five) statements of a request, and a
  small number of concurrent requests per session and per process. Past the
  budget the answer has no counts; enum fields then list their fixed
  vocabulary only.
- **One case folding.** The prefix is NFC-composed and trimmed here; the
  database lowers both the prefix and the stored value, so both sides fold
  with the same function and collation.
"""

from __future__ import annotations

import threading
import types
import unicodedata
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterator, Sequence

from fastapi import APIRouter, Request
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, SQLAlchemyError

from . import advisory_projection as admission
from . import database
from .database import VERIFIED_ASSET_SITE
from .finding_store import FINDING_SEVERITIES, FINDING_STATUSES
from .operator_access import SESSION_COOKIE, SITE_ROLES, OperatorAccessError, site_permissions, token_digest
from .operator_access_api import mark_protected_request, operator_read_sites

MAX_VALUES = 20
DEFAULT_VALUES = 10
MAX_PREFIX = 100
MAX_FILTER_VALUE = 160
MAX_VALUE_LENGTH = 256
BUDGET_MS = 1000
SESSION_SLOTS = 2
PROCESS_SLOTS = 8

_SEVERITY_ORDER = ("critical", "high", "medium", "low", "informational")
_STATUS_ORDER = ("active", "acknowledged", "resolved", "suppressed")
assert frozenset(_SEVERITY_ORDER) == FINDING_SEVERITIES and frozenset(_STATUS_ORDER) == FINDING_STATUSES


@dataclass(frozen=True)
class Field:
    column: str
    vocabulary: tuple[str, ...] | None = None


@dataclass(frozen=True)
class Entity:
    permission: str
    table: str
    fields: types.MappingProxyType


def _fields(**fields: Field) -> types.MappingProxyType:
    return types.MappingProxyType(fields)


# Fixed tables. Every SQL identifier below comes from here, never from a request.
ENTITIES = types.MappingProxyType({
    "findings": Entity("findings.read", "findings", _fields(
        severity=Field("severity", _SEVERITY_ORDER),
        status=Field("status", _STATUS_ORDER),
        category=Field("category"),
        rule_id=Field("rule_id"),
        site_id=Field("site_id"),
        asset_id=Field("asset_id"),
        sensor_id=Field("sensor_id"),
    )),
    "inventory": Entity("inventory.read", "cta", _fields(
        site_id=Field("site_id"),
        os=Field("os"),
        platform=Field("platform"),
        observation_source=Field("observation_source"),
        delivery_state=Field("delivery_state"),
    )),
})
_FROM = types.MappingProxyType({
    "findings": "findings",
    "inventory": "control_tower_assets cta",
})
_CONTROL_PARAMETERS = frozenset({"entity", "field", "prefix", "limit"})


class QueryValuesRefused(OperatorAccessError):
    """A refusal sent as ``{detail, code}`` by the operator access error handler."""


def _refuse(code: str, detail: str) -> QueryValuesRefused:
    return QueryValuesRefused(400, code, detail)


@dataclass(frozen=True)
class ValuesQuery:
    entity: str
    field: str
    prefix: str
    limit: int
    filters: tuple[tuple[str, str], ...]


def _printable(value: str) -> bool:
    return not any(unicodedata.category(char) in ("Cc", "Cs") for char in value)


# The stored-value form of ``_printable`` as a fixed, bound PostgreSQL pattern. Stored text cannot hold NUL or
# surrogates, so C0 controls after NUL, DEL and the C1 controls are exactly the characters ``_printable`` refuses.
_UNPRINTABLE_PATTERN = "[\\u0001-\\u001f\\u007f-\\u009f]"


def _selectable(value: object) -> bool:
    """Whether a stored value may be offered as an option: the same bounds the values statement applies."""

    return isinstance(value, str) and 0 < len(value) <= MAX_VALUE_LENGTH and _printable(value)


def parse_request(pairs: Sequence[tuple[str, str]]) -> ValuesQuery:
    """Validate the query string. Refusals use fixed messages that never echo caller text."""

    counts = Counter(name for name, _ in pairs)
    if any(count > 1 for count in counts.values()):
        raise _refuse("unsupported_parameter", "each parameter may appear only once")
    given = dict(pairs)
    entity = ENTITIES.get(given.get("entity", ""))
    if entity is None:
        raise _refuse("unsupported_entity", "the entity is not available for value completion")
    entity_name = given["entity"]
    if any(name not in _CONTROL_PARAMETERS and name not in entity.fields for name in given):
        raise _refuse("unsupported_parameter", "the request has a parameter that is not allowed")
    field_name = given.get("field", "")
    if field_name not in entity.fields:
        raise _refuse("unsupported_field", "the field is not available for value completion")

    raw_limit = given.get("limit")
    limit = DEFAULT_VALUES
    if raw_limit is not None:
        if not (raw_limit.isascii() and raw_limit.isdigit() and len(raw_limit) <= 2):
            raise _refuse("invalid_limit", f"limit must be 1 to {MAX_VALUES}")
        limit = int(raw_limit)
        if not 1 <= limit <= MAX_VALUES:
            raise _refuse("invalid_limit", f"limit must be 1 to {MAX_VALUES}")

    raw_prefix = given.get("prefix", "")
    if len(raw_prefix) > MAX_PREFIX * 4 or not _printable(raw_prefix):
        raise _refuse("invalid_prefix", f"prefix must be at most {MAX_PREFIX} printable characters")
    prefix = unicodedata.normalize("NFC", raw_prefix).strip()
    if len(prefix) > MAX_PREFIX:
        raise _refuse("invalid_prefix", f"prefix must be at most {MAX_PREFIX} printable characters")

    filters = _typed_filters(entity, given, skip=field_name)
    return ValuesQuery(entity_name, field_name, prefix, limit, filters)


def _typed_filters(entity: Entity, given: dict[str, str], *, skip: str | None = None) -> tuple[tuple[str, str], ...]:
    """Exact filter values in field-name order: 1 to ``MAX_FILTER_VALUE`` printable characters, enum fields only
    from their vocabulary. No trimming or case folding."""

    filters: list[tuple[str, str]] = []
    for name in sorted(entity.fields):
        value = given.get(name)
        if value is None or name == skip:
            continue
        field = entity.fields[name]
        if not 0 < len(value) <= MAX_FILTER_VALUE or not _printable(value) or (
                field.vocabulary is not None and value not in field.vocabulary):
            raise _refuse("invalid_filter", "a filter value is not valid")
        filters.append((name, value))
    return tuple(filters)


def parse_inventory_list_filters(pairs: Sequence[tuple[str, str]]) -> tuple[tuple[str, str], ...]:
    """Typed filters of ``GET /api/v1/control-tower/assets``: the inventory fields of the value read, each once, with
    the same exact-value bounds, so every value the read counts can be listed with exactly the same condition.

    Any other parameter, caller-provided authorization included, is refused with one fixed message.
    """

    counts = Counter(name for name, _ in pairs)
    if any(count > 1 for count in counts.values()):
        raise _refuse("unsupported_parameter", "each parameter may appear only once")
    entity = ENTITIES["inventory"]
    if any(name not in entity.fields for name in counts):
        raise _refuse("unsupported_parameter", "the request has a parameter that is not allowed")
    return _typed_filters(entity, dict(pairs))


@dataclass(frozen=True)
class Statements:
    values_sql: str
    total_sql: str
    params: dict[str, Any]


def build_statements(query: ValuesQuery, *, scoped: bool) -> Statements:
    """The counting statements. Only fixed identifiers are interpolated; every value is bound."""

    entity = ENTITIES[query.entity]
    alias = entity.table
    column = f"{alias}.{entity.fields[query.field].column}"
    clauses: list[str] = []
    params: dict[str, Any] = {}
    for index, (name, value) in enumerate(query.filters):
        clauses.append(f"{alias}.{entity.fields[name].column} = :filter_{index}")
        params[f"filter_{index}"] = value
    if query.entity == "findings":
        clauses.append(admission.VISIBLE)
    if scoped:
        clauses.append(f"{alias}.site_id = ANY(CAST(:authorized_sites AS text[]))")
        if query.entity == "inventory":
            clauses.append(VERIFIED_ASSET_SITE)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    # Only selectable values become options: non-empty, bounded and free of control characters. The total
    # still counts every matching row, so options never sum past it.
    value_clauses = [f"{column} IS NOT NULL", f"length({column}) BETWEEN 1 AND {MAX_VALUE_LENGTH}",
                     f"{column} !~ :unprintable"]
    params["unprintable"] = _UNPRINTABLE_PATTERN
    if query.prefix:
        value_clauses.append(f"starts_with(lower({column}), lower(:prefix))")
        params["prefix"] = query.prefix
    value_where = (where + " AND " if where else " WHERE ") + " AND ".join(value_clauses)
    source = _FROM[query.entity]
    params["row_limit"] = query.limit + 1
    values_sql = (f"SELECT {column} AS value, COUNT(*) AS count FROM {source}{value_where} "
                  f'GROUP BY {column} ORDER BY count DESC, {column} COLLATE "C" ASC LIMIT :row_limit')
    total_sql = f"SELECT COUNT(*) FROM {source}{where}"
    return Statements(values_sql, total_sql, params)


def _filters(query: ValuesQuery) -> dict[str, str]:
    return dict(query.filters)


def counted_reply(query: ValuesQuery, rows: Sequence[tuple[str, int]], *, matched_total: int) -> dict[str, Any]:
    # The statement already excludes unselectable values; this keeps the reply contract if a row ever slips past it.
    selectable = [(value, count) for value, count in rows if _selectable(value)]
    values = [{"value": value, "count": int(count)} for value, count in selectable[:query.limit]]
    return {"entity": query.entity, "field": query.field, "prefix": query.prefix, "limit": query.limit,
            "filters": _filters(query), "values": values, "counted": True, "truncated": len(selectable) > query.limit,
            "matched_total": int(matched_total)}


def uncounted_reply(query: ValuesQuery) -> dict[str, Any]:
    """The answer past the budget: the fixed vocabulary of an enum field, without counts."""

    vocabulary = ENTITIES[query.entity].fields[query.field].vocabulary or ()
    matching = [value for value in vocabulary if value.startswith(query.prefix.lower())]
    return {"entity": query.entity, "field": query.field, "prefix": query.prefix, "limit": query.limit,
            "filters": _filters(query), "values": [{"value": value, "count": None} for value in matching[:query.limit]],
            "counted": False, "truncated": len(matching) > query.limit, "matched_total": None}


class Slots:
    """Bounds concurrent value queries per key and per process; a full slot refuses instead of queueing."""

    def __init__(self, *, per_key: int, total: int) -> None:
        self._per_key = per_key
        self._total = total
        self._lock = threading.Lock()
        self._held: Counter[str] = Counter()

    def in_use(self) -> int:
        with self._lock:
            return sum(self._held.values())

    @contextmanager
    def slot(self, key: str) -> Iterator[None]:
        with self._lock:
            if self._held[key] >= self._per_key or sum(self._held.values()) >= self._total:
                raise OperatorAccessError(429, "query_values_busy", "value completion is busy; retry shortly",
                                          retry_after=1)
            self._held[key] += 1
        try:
            yield
        finally:
            with self._lock:
                self._held[key] -= 1
                if self._held[key] <= 0:
                    del self._held[key]


SLOTS = Slots(per_key=SESSION_SLOTS, total=PROCESS_SLOTS)


def _roles_holding(permission: str) -> list[str]:
    return [role for role in SITE_ROLES if permission in site_permissions(role)]


def _current_scope(connection: Any, token: str, permission: str) -> tuple[str, ...] | None:
    """Re-prove the session and read its grants inside the counting snapshot.

    Returns None for an administrator (every site), else the granted site IDs
    whose role holds ``permission``. Raises 401 if the session is no longer
    active in this snapshot.
    """

    actor = connection.execute(text(
        "SELECT a.operator_id, a.administrator FROM operator_sessions s "
        "JOIN operator_accounts a ON a.operator_id = s.operator_id "
        "WHERE s.token_digest = :digest AND a.status = 'active' AND NOT a.must_change_password "
        "AND s.revoked_at IS NULL AND s.idle_expires_at > clock_timestamp() AND s.expires_at > clock_timestamp()"
    ), {"digest": token_digest(token)}).mappings().first()
    if actor is None:
        raise OperatorAccessError(401, "session_expired", "the session has ended; sign in again")
    if actor["administrator"]:
        return None
    rows = connection.execute(text(
        "SELECT g.site_id FROM operator_site_grants g JOIN sites s ON s.site_id = g.site_id "
        "WHERE g.operator_id = :operator AND g.role = ANY(CAST(:roles AS text[])) ORDER BY g.site_id"
    ), {"operator": actor["operator_id"], "roles": _roles_holding(permission)}).scalars().all()
    return tuple(str(site) for site in rows)


def _intersect(gate: tuple[str, ...] | None, current: tuple[str, ...] | None) -> tuple[str, ...] | None:
    if gate is None:
        return current
    if current is None:
        return gate
    allowed = set(current)
    return tuple(site for site in gate if site in allowed)


def _timed_out(exc: DBAPIError) -> bool:
    return getattr(exc.orig, "pgcode", None) == "57014"


def compute_values(query: ValuesQuery, *, token: str, gate_sites: tuple[str, ...] | None) -> dict[str, Any]:
    """Count the values in one read-only snapshot that also proves the caller's current grants."""

    permission = ENTITIES[query.entity].permission
    engine = database.get_engine().execution_options(isolation_level="REPEATABLE READ")
    proven = False
    try:
        with engine.connect() as connection, connection.begin():
            connection.execute(text("SET TRANSACTION READ ONLY"))
            connection.execute(text(f"SET LOCAL statement_timeout = {int(BUDGET_MS)}"))
            sites = _intersect(gate_sites, _current_scope(connection, token, permission))
            proven = True
            if sites is not None and not sites:
                return counted_reply(query, [], matched_total=0)
            statements = build_statements(query, scoped=sites is not None)
            params = dict(statements.params)
            if sites is not None:
                params["authorized_sites"] = list(sites)
            if query.entity == "findings":
                params.update(admission.bindings(connection))
            total = int(connection.execute(text(statements.total_sql), params).scalar_one())
            rows = [(row[0], row[1]) for row in connection.execute(text(statements.values_sql), params).all()]
            return counted_reply(query, rows, matched_total=total)
    except DBAPIError as exc:
        if proven and _timed_out(exc):
            return uncounted_reply(query)
        raise OperatorAccessError(500, None, "value completion is unavailable") from exc
    except SQLAlchemyError as exc:
        raise OperatorAccessError(500, None, "value completion is unavailable") from exc


router = APIRouter(prefix="/api/v1")


@router.get("/scoped-query-values")
def scoped_query_values(request: Request) -> dict[str, Any]:
    mark_protected_request(request)
    query = parse_request(request.query_params.multi_items())
    with operator_read_sites(request, ENTITIES[query.entity].permission) as gate_sites:
        token = request.cookies[SESSION_COOKIE]
        with SLOTS.slot(token_digest(token)):
            return compute_values(query, token=token, gate_sites=gate_sites)
