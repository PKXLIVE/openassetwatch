"""Site-scoped operator routes for the remediation retest queue (EXPERIMENTAL).

Every route is a POST from one operator session on one site: a trusted
origin, the session's CSRF token and the named site permission, checked again
inside the store transaction and once more before the answer is disclosed.
The administrative token is never a credential here. Reads use ``work.read``;
every change uses ``work.update``. Reviews additionally require an operator
other than the result's submitter.

No route runs a check, contacts a target, starts a collection, or changes a
finding or work item. Mounting these routes in the application is a shared
integration step reserved for WORK: ``mount_remediation_retest_routes(app)`` adds each route
with its no-store dependency, like the other site routers.
"""

from typing import Any, Callable

from fastapi import APIRouter, Depends, Path, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError, OperationalError

from . import remediation_retest_contracts as c
from .operator_access_api import (mark_protected_request, operator_site_done, operator_site_post,
                                  operator_site_reconfirm)
from .remediation_retest_store import RetestError, SqlRemediationRetestStore


SITE = r"^[A-Za-z0-9._-]{1,128}$"
BASE = "/api/v1/sites/{site_id}/remediation/retests"
# Serialization failure, deadlock, unique violation.
CONFLICT_SQLSTATES = frozenset({"40001", "40P01", "23505"})
NO_STORE = {"Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff"}


def build_remediation_retest_router(
        *, store_factory: Callable[[dict[str, Any]], SqlRemediationRetestStore] = SqlRemediationRetestStore,
) -> APIRouter:
    # Every response, body validation refusals included, is sent with no-store.
    router = APIRouter(dependencies=[Depends(mark_protected_request)])

    def run(request: Request, response: Response, site_id: str, permission: str, operation, status: int = 200):
        context = operator_site_post(request, permission, site_id)
        try:
            result = operation(store_factory(context))
        except RetestError as exc:
            return JSONResponse({"detail": exc.detail, "code": exc.code}, status_code=exc.status, headers=NO_STORE)
        except (IntegrityError, OperationalError) as exc:
            # Only a lost race is a conflict. Any other database failure, including a constraint the state
            # machine should never violate, is surfaced rather than disguised as a stale revision.
            if getattr(getattr(exc, "orig", None), "pgcode", None) in CONFLICT_SQLSTATES:
                return JSONResponse({"detail": "the retest changed; reload and try again", "code": "revision_conflict"},
                                    status_code=409, headers=NO_STORE)
            if isinstance(exc, IntegrityError):
                raise
            return JSONResponse({"detail": "the retest queue is unavailable", "code": "retest_unavailable"},
                                status_code=503, headers=NO_STORE)
        operator_site_reconfirm(request, context, permission)
        operator_site_done(context)
        response.headers.update(NO_STORE)
        if isinstance(result, tuple):  # create: (item, replayed)
            item, replayed = result
            response.status_code = 200 if replayed else 201
            return {"request": item, "replayed": replayed}
        response.status_code = status
        return result

    @router.post(BASE, status_code=201)
    def create(payload: c.RetestCreate, request: Request, response: Response,
               site_id: str = Path(..., pattern=SITE)):
        return run(request, response, site_id, "work.update", lambda store: store.create(payload))

    @router.post(BASE + "/query")
    def query(payload: c.RetestQuery, request: Request, response: Response,
              site_id: str = Path(..., pattern=SITE)):
        return run(request, response, site_id, "work.read",
                   lambda store: store.list(state=payload.state, limit=payload.limit, offset=payload.offset))

    @router.post(BASE + "/claim")
    def claim(payload: c.RetestClaim, request: Request, response: Response,
              site_id: str = Path(..., pattern=SITE)):
        return run(request, response, site_id, "work.update", lambda store: {"request": store.claim(payload)})

    @router.post(BASE + "/reconcile")
    def reconcile(payload: c.RetestReconcile, request: Request, response: Response,
                  site_id: str = Path(..., pattern=SITE)):
        return run(request, response, site_id, "work.update", lambda store: store.reconcile())

    request_path = BASE + "/{request_id}"
    rid = Path(..., pattern=c.REQUEST_ID_PATTERN)

    @router.post(request_path + "/view")
    def view(payload: c.RetestView, request: Request, response: Response,
             site_id: str = Path(..., pattern=SITE), request_id: str = rid):
        return run(request, response, site_id, "work.read", lambda store: store.get(request_id))

    def action(name: str, model, method: str):
        def endpoint(payload: model, request: Request, response: Response,  # type: ignore[valid-type]
                     site_id: str = Path(..., pattern=SITE), request_id: str = rid):
            return run(request, response, site_id, "work.update",
                       lambda store: {"request": getattr(store, method)(request_id, payload)})

        endpoint.__name__ = f"retest_{name}"
        router.post(request_path + "/" + name)(endpoint)

    for name, model, method in (("assign", c.RetestAssign, "assign"), ("cancel", c.RetestCancel, "cancel"),
                                ("heartbeat", c.RetestHeartbeat, "heartbeat"), ("result", c.RetestResult, "submit"),
                                ("failure", c.RetestFailure, "fail"), ("review", c.RetestReview, "review")):
        action(name, model, method)

    return router


def mount_remediation_retest_routes(app: Any, **options: Any) -> list[Any]:
    """Add every retest route to ``app`` as a plain route, keeping its dependencies and status code.

    Returns the mounted routes so a caller (or test) can remove them again.
    """

    mounted = []
    for route in build_remediation_retest_router(**options).routes:
        app.add_api_route(route.path, route.endpoint, methods=sorted(route.methods), name=route.name,
                          status_code=route.status_code, dependencies=list(route.dependencies))
        mounted.append(app.router.routes[-1])
    return mounted
