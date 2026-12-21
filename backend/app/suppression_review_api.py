"""Routes for reviewed false-positive suppression of one finding, mounted by the product application.

Reads need ``findings.read`` on the site (the proposal preview needs ``findings.suppress``); writes need one
operator session, a trusted Origin, the session CSRF token, ``findings.suppress`` on the site and an
``Idempotency-Key``. The store proves the session and grant again inside each read snapshot and write transaction.
Unknown and foreign sites, findings and reviews are refused alike with 404. Refused writes that passed the gate are
audited. Every response is sent with ``Cache-Control: no-store``: the router dependency marks routed requests, and
``SuppressionReviewNoStoreMiddleware`` covers refusals sent before routing or before dependencies run (body size
and length metadata, malformed JSON, unknown paths and methods).
"""

from typing import Annotated, Any, Callable, Literal

from fastapi import APIRouter, Depends, Path, Query, Request
from sqlalchemy.exc import IntegrityError, OperationalError

from . import suppression_review_contracts as c
from .operator_access import SESSION_COOKIE, OperatorAccessError, token_digest
from .operator_access_api import (
    mark_protected_request,
    operator_read_sites,
    operator_site_done,
    operator_site_post,
    record_site_action,
    site_visible,
)
from .suppression_review_store import SqlSuppressionReviewStore

AUDIT_EVENT = "suppression-review"
_RACE_CONSTRAINTS = {"uq_suppression_reviews_live", "suppression_review_events_review_id_revision_key",
                     "suppression_review_subjects_pkey"}
# The same actor sending one key for two different findings at once passes the replay check under two subject locks.
_KEY_CONSTRAINT = "uq_suppression_review_events_receipt"

class SuppressionReviewNoStoreMiddleware:
    """Sends ``Cache-Control: no-store`` on every response to a suppression review path, decided from the request
    path at entry. Mounted outside the body-limit middleware so its 400 and 413 refusals are covered too. Other
    paths are untouched."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or not c.ROUTE_PATH.fullmatch(str(scope.get("path") or "")):
            await self.app(scope, receive, send)
            return

        async def stamped(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                headers = [(name, value) for name, value in message.get("headers", [])
                           if name.lower() != b"cache-control"]
                message = {**message, "headers": [*headers, (b"cache-control", b"no-store")]}
            await send(message)

        await self.app(scope, receive, stamped)


SiteId = Annotated[str, Path(pattern=c.SITE_ID, max_length=c.MAX_SITE_ID)]
ReviewId = Annotated[str, Path(pattern=c.REVIEW_ID)]
FindingQuery = Annotated[str, Query(pattern=c.FINDING_ID)]


def _read_store(request: Request, site_id: str, permission: str = c.READ_PERMISSION) -> SqlSuppressionReviewStore:
    """A site the session cannot read is unknown (404); a readable site without ``permission`` is 403."""

    with operator_read_sites(request, c.READ_PERMISSION) as readable:
        if not site_visible(readable, site_id):
            raise c.not_found("site")
    if permission != c.READ_PERMISSION:
        with operator_read_sites(request, permission) as permitted:
            if not site_visible(permitted, site_id):
                raise OperatorAccessError(403, "permission_denied", "this action is not allowed")
    return SqlSuppressionReviewStore({"site_id": site_id,
                                      "token_digest": token_digest(request.cookies.get(SESSION_COOKIE, ""))})


def _write(request: Request, site_id: str, action: str,
           operation: Callable[[SqlSuppressionReviewStore, str], dict[str, Any]]) -> dict[str, Any]:
    context = operator_site_post(request, c.WRITE_PERMISSION, site_id)
    store = SqlSuppressionReviewStore({**context, "token_digest": token_digest(context["token"])})
    try:
        key = c.check_idempotency_key(request.headers.get("Idempotency-Key"))
        try:
            result = operation(store, key)
        except OperationalError as exc:
            if getattr(exc.orig, "pgcode", None) not in ("40001", "40P01"):
                raise
            raise c.conflict("revision_conflict", "concurrent change; reload and try again") from None
        except IntegrityError as exc:
            constraint = getattr(getattr(exc.orig, "diag", None), "constraint_name", None)
            if constraint == _KEY_CONSTRAINT:
                raise c.conflict("idempotency_key_reused", "this idempotency key was used for a different request")                     from None
            if constraint not in _RACE_CONSTRAINTS:
                raise
            raise c.conflict("revision_conflict", "concurrent change; reload and try again") from None
    except c.SuppressionReviewError as refusal:
        record_site_action(request, context, event_type=AUDIT_EVENT, outcome="refused",
                           reason=f"{action}:{refusal.code or 'not_found'}")
        raise
    operator_site_done(context)
    return result


def build_suppression_review_router() -> APIRouter:
    router = APIRouter(dependencies=[Depends(mark_protected_request)])
    base = "/api/v1/sites/{site_id}/suppression-reviews"

    @router.get(base)
    def list_reviews(site_id: SiteId, request: Request,
                     state: Literal["proposed", "approved", "rejected", "revoked", "superseded"] | None = None,
                     finding_id: Annotated[str | None, Query(pattern=c.FINDING_ID)] = None,
                     limit: Annotated[int, Query(ge=1, le=c.MAX_PAGE)] = 50,
                     offset: Annotated[int, Query(ge=0, le=c.MAX_OFFSET)] = 0) -> dict[str, Any]:
        return _read_store(request, site_id).list_reviews(state=state, finding_id=finding_id, limit=limit,
                                                          offset=offset)

    @router.get(base + "/finding")
    def finding_view(site_id: SiteId, finding_id: FindingQuery, request: Request) -> dict[str, Any]:
        return _read_store(request, site_id).finding_view(finding_id)

    @router.get(base + "/preview")
    def preview(site_id: SiteId, finding_id: FindingQuery, request: Request) -> dict[str, Any]:
        return _read_store(request, site_id, c.WRITE_PERMISSION).preview(finding_id)

    @router.get(base + "/{review_id}")
    def detail(site_id: SiteId, review_id: ReviewId, request: Request) -> dict[str, Any]:
        return _read_store(request, site_id).detail(review_id)

    @router.get(base + "/{review_id}/history")
    def history(site_id: SiteId, review_id: ReviewId, request: Request,
                limit: Annotated[int, Query(ge=1, le=c.MAX_PAGE)] = 50,
                offset: Annotated[int, Query(ge=0, le=c.MAX_OFFSET)] = 0) -> dict[str, Any]:
        return _read_store(request, site_id).history(review_id, limit=limit, offset=offset)

    @router.post(base)
    def propose(site_id: SiteId, payload: c.ProposeRequest, request: Request) -> dict[str, Any]:
        return _write(request, site_id, "propose", lambda store, key: store.propose(payload, key))

    def action_route(action: str, model: type) -> None:
        # Annotations are evaluated here (no postponed evaluation in this module), so each route gets its own body.
        def handler(site_id: SiteId, review_id: ReviewId, payload: model, request: Request) -> dict[str, Any]:  # type: ignore[valid-type]
            return _write(request, site_id, action,
                          lambda store, key: store.act(review_id, action, payload.model_dump(mode="json"), key))

        handler.__name__ = f"{action}_suppression_review"
        router.add_api_route(base + "/{review_id}/" + action, handler, methods=["POST"], name=handler.__name__)

    for action, model in c.ACTION_MODELS.items():
        action_route(action, model)
    return router
