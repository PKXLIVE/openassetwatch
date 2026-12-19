"""My Work routes: the signed-in operator's assigned finding work, and explicit (re)assignment of existing work.

Mounted in the product application by ``app.main``. Every route needs one operator session; the shared
administrative token is never a credential. ``/my-work`` is always the caller's own: no parameter can name another
operator, and an unknown or repeated query parameter is refused. Site routes need ``work.read`` and
``findings.read`` on the site; changes also need ``work.update`` on the site (plus the proposed ``work.assign`` to
name or displace another operator, which no role or administrator holds until the owner decides who may), a
trusted ``Origin``, the session's CSRF token and an ``Idempotency-Key``. Sites, and work items outside the named
site, are refused alike with ``404``. Every response, refusals included, is sent with ``Cache-Control: no-store``:
from request entry by ``MyWorkNoStoreMiddleware``, so refusals decided before routing or body validation are
covered too. Nothing here changes a finding or a finding work item.
"""

from __future__ import annotations

import re
from contextlib import contextmanager
from typing import Any, Callable, Iterator

from fastapi import APIRouter, Depends, Query, Request
from fastapi import Path as ApiPath
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.responses import Response
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from . import my_work_contracts as contracts
from . import operator_access_api as access
from .my_work_contracts import AssignmentFilter, AssignRequest, ReleaseRequest, Severity, State
from .my_work_store import MyWorkError, SqlMyWorkStore
from .operator_access import OperatorAccessError
from .operator_access_api import (
    mark_protected_request,
    operator_site_done,
    operator_site_post,
    operator_site_reconfirm,
    record_site_action,
)

AUDIT_EVENT = "work-assignment-change"
_PROTECTED = [Depends(mark_protected_request)]

# The exact write endpoints and their body limit: the same-origin bridge's limit (``maxBodyBytes`` in
# ``frontend/lib/my-work-bridge.ts``). It applies to these two endpoints only; other site routes keep theirs.
WRITE_PATH = re.compile(r"/api/v1/sites/[^/]+/work-assignments/[^/]+/(?:assign|release)")
WRITE_BODY_BYTES = 4096
# Every My Work path, mounted or not: the policy follows the request path, not the route that matched.
_NO_STORE_PATH = re.compile(r"/api/v1/my-work(?:/.*)?|/api/v1/sites/[^/]+/work-assignments(?:/.*)?", re.DOTALL)


class MyWorkNoStoreMiddleware:
    """``Cache-Control: no-store`` on every response to a My Work path, from request entry.

    A route dependency marks a request only once routing and body parsing reached it. Body-limit refusals, invalid
    JSON, unknown sub-paths and wrong methods are answered before that, so this applies the policy by path, outside
    the body limit. It only replaces the cache header; status and body are unchanged.
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or not _NO_STORE_PATH.fullmatch(str(scope.get("path") or "")):
            await self.app(scope, receive, send)
            return

        async def stamped(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                headers = [(name, value) for name, value in message.get("headers", [])
                           if name.lower() != b"cache-control"]
                message = {**message, "headers": [*headers, (b"cache-control", b"no-store")]}
            await send(message)

        await self.app(scope, receive, stamped)


INVALID_REQUEST = {"detail": "the request is invalid", "code": "invalid_request"}


async def request_validation_error_response(request: Request, exc: Exception) -> Response:
    """A fixed, non-reflective ``422`` for an invalid request to a My Work path; other paths keep the default.

    The framework's default answer echoes the refused input and its location. Echoing is a disclosure, and input the
    response cannot encode (a lone surrogate decoded from a JSON escape) turns the refusal into a server error. My
    Work paths therefore get one fixed body naming nothing from the request. The decision follows the request path,
    like ``MyWorkNoStoreMiddleware``; no other route's validation answer changes.
    """

    assert isinstance(exc, RequestValidationError)
    if not _NO_STORE_PATH.fullmatch(str(request.scope.get("path") or "")):
        return await request_validation_exception_handler(request, exc)
    return JSONResponse(status_code=422, content=INVALID_REQUEST, headers={"Cache-Control": "no-store"})


_Site =ApiPath(..., pattern=contracts.SITE_ID_PATTERN)
_Work = ApiPath(..., pattern=contracts.WORK_ITEM_ID_PATTERN)
_Limit = Query(50, ge=1, le=contracts.MAX_PAGE)
_Offset = Query(0, ge=0, le=contracts.MAX_OFFSET)


def _unavailable(exc: Exception) -> OperatorAccessError:
    error = OperatorAccessError(500, None, "my work is unavailable")
    error.__cause__ = exc
    return error


@contextmanager
def _actor_read(request: Request, allowed: tuple[str, ...]) -> Iterator[dict[str, Any]]:
    """One operator session (never the administrative token), and only the named query parameters, each once.

    Success counts as session activity; a refusal does not.
    """

    access._protected_read(request)
    access._single_principal(request)
    context = access._session(request)
    keys = [key for key, _ in request.query_params.multi_items()]
    if len(keys) != len(set(keys)) or not set(keys) <= set(allowed):
        raise OperatorAccessError(400, "invalid_query", "the query has an unknown or repeated parameter")
    yield context
    access._activity(context)


def _read(context: dict[str, Any], operation: Callable[[SqlMyWorkStore], Any]) -> Any:
    try:
        return operation(SqlMyWorkStore(context))
    except SQLAlchemyError as exc:
        raise _unavailable(exc) from exc


# Unique constraints that can only fail when two changes raced past the locks; anything else is a fault, not a
# conflict, and is answered as unavailable.
_RACE_CONSTRAINTS = {
    "uq_my_work_assignment_events_receipt": ("idempotency_key_reused",
                                             "this idempotency key was used for a different request"),
    "my_work_assignments_work_item_id_key": ("revision_conflict", "the assignment changed; reload it and try again"),
    "my_work_assignment_events_assignment_id_revision_key": ("revision_conflict",
                                                             "the assignment changed; reload it and try again"),
}


def _refused(request: Request, context: dict[str, Any], reason: str) -> None:
    record_site_action(request, context, event_type=AUDIT_EVENT, outcome="refused", reason=reason)


def _gate(request: Request, site_id: str) -> dict[str, Any]:
    """``operator_site_post`` for ``work.update``, auditing the refusals it decides about a verified session.

    A refusal for the site (no grant, or a role without ``work.update``) is recorded against the operator and the site
    they named. A request that failed the origin or CSRF check may be forged, so it is never attributed to the session.
    """

    try:
        return operator_site_post(request, contracts.TAKE_PERMISSION, site_id)
    except OperatorAccessError as refusal:
        if refusal.status in (403, 404) and refusal.code in (None, "permission_denied"):
            _refused(request, {**access._session(request), "site_id": site_id}, refusal.code or "not_found")
        raise


def _write(request: Request, site_id: str, operation: Callable[[SqlMyWorkStore, str], dict[str, Any]]) -> Any:
    context = _gate(request, site_id)
    key = request.headers.get("Idempotency-Key")
    if not contracts.valid_idempotency_key(key):
        _refused(request, context, "idempotency_key_required")
        raise OperatorAccessError(400, "idempotency_key_required",
                                  "send an Idempotency-Key of 16 to 128 letters, digits, - or _")
    try:
        result = operation(SqlMyWorkStore(context), key)
    except MyWorkError as refusal:
        # Every refusal decided inside the store is audited against the authenticated actor and site.
        _refused(request, context, refusal.code or "not_found")
        raise
    except IntegrityError as exc:
        # A constraint caught a race the locks should have serialized. Nothing was written; never retried. The audit
        # names the constraint so a lock regression is visible.
        constraint = getattr(getattr(exc.orig, "diag", None), "constraint_name", None)
        if constraint not in _RACE_CONSTRAINTS:
            raise _unavailable(exc) from exc
        code, detail = _RACE_CONSTRAINTS[constraint]
        _refused(request, context, f"{code} constraint_race {constraint}")
        raise MyWorkError(409, code, detail) from None
    except SQLAlchemyError as exc:
        raise _unavailable(exc) from exc
    # The change is committed; disclose it only while the same session still reads the site.
    operator_site_reconfirm(request, context, contracts.READ_PERMISSIONS[0])
    operator_site_done(context)
    return result


def build_my_work_router() -> APIRouter:
    router = APIRouter(prefix="/api/v1")

    @router.get("/my-work", dependencies=_PROTECTED)
    def my_work(request: Request, site_id: str | None = Query(None, pattern=contracts.SITE_ID_PATTERN),
                state: State = Query("active"), severity: Severity | None = Query(None), limit: int = _Limit,
                offset: int = _Offset) -> dict[str, Any]:
        """The signed-in operator's own assigned work on sites they can read now."""

        with _actor_read(request, ("site_id", "state", "severity", "limit", "offset")) as context:
            return _read(context, lambda store: store.my_work(state=state, site_id=site_id, severity=severity,
                                                              limit=limit, offset=offset))

    @router.get("/my-work/summary", dependencies=_PROTECTED)
    def my_work_summary(request: Request) -> dict[str, Any]:
        """Counts of the signed-in operator's own work; each equals the total of the matching list."""

        with _actor_read(request, ()) as context:
            return _read(context, lambda store: store.summary())

    @router.get("/sites/{site_id}/work-assignments", dependencies=_PROTECTED)
    def work_queue(request: Request, site_id: str = _Site, assignment: AssignmentFilter = Query("any"),
                   assignee_id: str | None = Query(None, pattern=contracts.OPERATOR_ID_PATTERN),
                   state: State = Query("active"), severity: Severity | None = Query(None), limit: int = _Limit,
                   offset: int = _Offset) -> dict[str, Any]:
        allowed = ("assignment", "assignee_id", "state", "severity", "limit", "offset")
        with _actor_read(request, allowed) as context:
            return _read(context, lambda store: store.queue(site_id, assignment=assignment, assignee_id=assignee_id,
                                                            state=state, severity=severity, limit=limit,
                                                            offset=offset))

    @router.get("/sites/{site_id}/work-assignments/candidates", dependencies=_PROTECTED)
    def work_candidates(request: Request, site_id: str = _Site) -> dict[str, Any]:
        with _actor_read(request, ()) as context:
            return _read(context, lambda store: store.candidates(site_id))

    @router.get("/sites/{site_id}/work-assignments/{work_item_id}/history", dependencies=_PROTECTED)
    def work_history(request: Request, site_id: str = _Site, work_item_id: str = _Work, limit: int = _Limit,
                     offset: int = _Offset) -> dict[str, Any]:
        with _actor_read(request, ("limit", "offset")) as context:
            return _read(context, lambda store: store.history(site_id, work_item_id, limit=limit, offset=offset))

    @router.post("/sites/{site_id}/work-assignments/{work_item_id}/assign", dependencies=_PROTECTED)
    def assign_work(payload: AssignRequest, request: Request, site_id: str = _Site,
                    work_item_id: str = _Work) -> dict[str, Any]:
        return _write(request, site_id, lambda store, key: store.assign(
            work_item_id=work_item_id, assignee=payload.assignee_operator_id,
            expected_revision=payload.expected_revision, reason=payload.reason, idempotency_key=key))

    @router.post("/sites/{site_id}/work-assignments/{work_item_id}/release", dependencies=_PROTECTED)
    def release_work(payload: ReleaseRequest, request: Request, site_id: str = _Site,
                     work_item_id: str = _Work) -> dict[str, Any]:
        return _write(request, site_id, lambda store, key: store.release(
            work_item_id=work_item_id, expected_revision=payload.expected_revision, reason=payload.reason,
            idempotency_key=key))

    return router
