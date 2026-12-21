"""Site-scoped asset ownership routes, mounted in the product application by ``app.main``.

Reads need ``inventory.read`` on the named site. Changes need ``ownership.manage`` (reviewers on their sites and
administrators), one operator session, a trusted ``Origin``, the session's CSRF token and an ``Idempotency-Key``;
the actor is always the session's operator. Unknown and foreign sites, assets and links are refused alike with
``404``. Every response, refusals included, is sent with ``Cache-Control: no-store``: the routes mark themselves,
and ``AssetOwnerNoStoreMiddleware`` also covers answers given before any route runs.
"""

from __future__ import annotations

import re
from typing import Any, Callable

from fastapi import APIRouter, Depends, Query, Request
from fastapi import Path as ApiPath
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from . import asset_owner_contracts as contracts
from .asset_owner_contracts import AssignRequest, OwnerRole, RemoveRequest, RoleRequest
from .asset_owner_store import AssetOwnerError, SqlAssetOwnerStore
from .operator_access import OperatorAccessError
from .operator_access_api import (
    mark_protected_request,
    operator_read_sites,
    operator_site_done,
    operator_site_post,
    operator_site_reconfirm,
    record_site_action,
    site_visible,
)

AUDIT_EVENT = "asset-owner-change"
_PROTECTED = [Depends(mark_protected_request)]
_OWNER_PATH = re.compile(r"^/api/v1/sites/[^/]+/asset-owners(?:/|$)")


class AssetOwnerNoStoreMiddleware:
    """Sends ``Cache-Control: no-store`` on every response to an ownership path, from request entry.

    A route dependency marks only requests that reach the route. Answers given earlier, such as the body bound's
    ``400`` and ``413``, an unmatched method or path, or a malformed body, are stamped here by path alone.
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or not _OWNER_PATH.match(str(scope.get("path") or "")):
            await self.app(scope, receive, send)
            return

        started = False

        async def stamped(message: dict[str, Any]) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                headers = [(name, value) for name, value in message.get("headers", [])
                           if name.lower() != b"cache-control"]
                message = {**message, "headers": [*headers, (b"cache-control", b"no-store")]}
            await send(message)

        try:
            await self.app(scope, receive, stamped)
        except Exception:
            # The server's outer error middleware cannot stamp this response.
            # Send a constant fault only if nothing has started; re-raise for observability.
            if not started:
                await JSONResponse(status_code=500, content={"detail": "internal server error"},
                                   headers={"Cache-Control": "no-store"})(scope, receive, stamped)
            raise
_Site = ApiPath(..., pattern=contracts.SITE_ID_PATTERN)
_Link = ApiPath(..., pattern=contracts.LINK_ID_PATTERN)


def _asset_query(required: bool) -> Any:
    return Query(... if required else None, min_length=1, max_length=160, pattern=contracts.ASSET_ID_PATTERN)


def _unavailable(exc: Exception) -> OperatorAccessError:
    error = OperatorAccessError(500, None, "asset ownership is unavailable")
    error.__cause__ = exc
    return error


def _read(operation: Callable[[], Any], missing: str) -> Any:
    try:
        result = operation()
    except SQLAlchemyError as exc:
        raise _unavailable(exc) from exc
    if result is None:
        raise OperatorAccessError(404, None, f"{missing} not found")
    return result


def _visible(site_ids: tuple[str, ...] | None, site_id: str) -> None:
    if not site_visible(site_ids, site_id):
        raise OperatorAccessError(404, None, "site not found")


def _write(request: Request, site_id: str, reason: str,
           operation: Callable[[SqlAssetOwnerStore, str, str], dict[str, Any]]) -> dict[str, Any]:
    context = operator_site_post(request, contracts.MANAGE_PERMISSION, site_id)
    key = request.headers.get("Idempotency-Key")
    if not contracts.valid_idempotency_key(key):
        raise OperatorAccessError(400, "idempotency_key_required",
                                  "send an Idempotency-Key of 16 to 128 letters, digits, - or _")
    try:
        cleaned = contracts.clean_reason(reason)
    except ValueError:
        raise OperatorAccessError(400, "invalid_reason", "give a reason of 1 to 500 printable characters") from None
    try:
        result = operation(SqlAssetOwnerStore(context), cleaned, key)
    except AssetOwnerError as refusal:
        # Refusals inside the store (unknown asset or link, conflicts) are audited; an unaudited refusal fails closed.
        record_site_action(request, context, event_type=AUDIT_EVENT, outcome="refused",
                           reason=refusal.code or "not_found")
        raise
    except IntegrityError as exc:
        # A constraint caught a race the locks should have serialized. Nothing was written; never retry it. The
        # audit names the backstop so a lock regression is visible, while the caller gets the ordinary answer.
        constraint = getattr(getattr(exc.orig, "diag", None), "constraint_name", None)
        if constraint == "uq_asset_owner_events_receipt":
            code, detail = "idempotency_key_reused", "this idempotency key was used for a different request"
        else:
            code, detail = "revision_conflict", "the owners changed; reload them and try again"
        record_site_action(request, context, event_type=AUDIT_EVENT, outcome="refused",
                           reason=f"{code} constraint_race {constraint or 'unknown'}")
        raise AssetOwnerError(409, code, detail) from None
    except SQLAlchemyError as exc:
        raise _unavailable(exc) from exc
    # The change is committed; disclose the result only if the session still reads this site.
    operator_site_reconfirm(request, context, contracts.READ_PERMISSION)
    operator_site_done(context)
    return result


def build_asset_owner_router() -> APIRouter:
    router = APIRouter(prefix="/api/v1")

    @router.get("/sites/{site_id}/asset-owners", dependencies=_PROTECTED)
    def list_asset_owners(
        request: Request,
        site_id: str = _Site,
        asset_id: str | None = _asset_query(False),
        owner_id: str | None = Query(None, pattern=contracts.OPERATOR_ID_PATTERN),
        role: OwnerRole | None = Query(None),
        include_removed: bool = Query(False),
        limit: int = Query(50, ge=1, le=contracts.MAX_PAGE),
        offset: int = Query(0, ge=0, le=contracts.MAX_OFFSET),
    ) -> dict[str, Any]:
        """Owner links on one site, filtered by asset, owner or role. An owner outside the site matches nothing."""

        with operator_read_sites(request, contracts.READ_PERMISSION) as site_ids:
            _visible(site_ids, site_id)
            return _read(lambda: SqlAssetOwnerStore().list_links(
                site_id, asset_id=asset_id, owner_id=owner_id, role=role, include_removed=include_removed,
                limit=limit, offset=offset), "site")

    @router.get("/sites/{site_id}/asset-owners/asset", dependencies=_PROTECTED)
    def asset_owner_detail(request: Request, site_id: str = _Site,
                           asset_id: str = _asset_query(True)) -> dict[str, Any]:
        """Active owners, revision and responsibility status of one asset."""

        with operator_read_sites(request, contracts.READ_PERMISSION) as site_ids:
            _visible(site_ids, site_id)
            return _read(lambda: SqlAssetOwnerStore().asset_detail(site_id, asset_id), "asset")

    @router.get("/sites/{site_id}/asset-owners/history", dependencies=_PROTECTED)
    def asset_owner_history(
        request: Request,
        site_id: str = _Site,
        asset_id: str = _asset_query(True),
        limit: int = Query(50, ge=1, le=contracts.MAX_PAGE),
        offset: int = Query(0, ge=0, le=contracts.MAX_OFFSET),
    ) -> dict[str, Any]:
        with operator_read_sites(request, contracts.READ_PERMISSION) as site_ids:
            _visible(site_ids, site_id)
            return _read(lambda: SqlAssetOwnerStore().history(site_id, asset_id, limit=limit, offset=offset),
                         "asset")

    @router.get("/sites/{site_id}/asset-owners/candidates", dependencies=_PROTECTED)
    def asset_owner_candidates(request: Request, site_id: str = _Site) -> dict[str, Any]:
        """Operators who may be named owners. Only for managers, and only operators granted on this site."""

        with operator_read_sites(request, contracts.READ_PERMISSION) as readable:
            _visible(readable, site_id)
            with operator_read_sites(request, contracts.MANAGE_PERMISSION) as managed:
                if not site_visible(managed, site_id):
                    raise OperatorAccessError(403, "permission_denied", "this action is not allowed")
                return _read(lambda: SqlAssetOwnerStore().candidates(site_id), "site")

    @router.post("/sites/{site_id}/asset-owners/assign", dependencies=_PROTECTED)
    def assign_asset_owner(payload: AssignRequest, request: Request, site_id: str = _Site) -> dict[str, Any]:
        return _write(request, site_id, payload.reason, lambda store, reason, key: store.assign(
            asset_id=payload.asset_id, owner_id=payload.owner_id, role=payload.role, reason=reason,
            expected_revision=payload.expected_revision, idempotency_key=key))

    @router.post("/sites/{site_id}/asset-owners/{link_id}/role", dependencies=_PROTECTED)
    def change_asset_owner_role(payload: RoleRequest, request: Request, site_id: str = _Site,
                                link_id: str = _Link) -> dict[str, Any]:
        return _write(request, site_id, payload.reason, lambda store, reason, key: store.change_role(
            link_id=link_id, role=payload.role, reason=reason, expected_revision=payload.expected_revision,
            idempotency_key=key))

    @router.post("/sites/{site_id}/asset-owners/{link_id}/remove", dependencies=_PROTECTED)
    def remove_asset_owner(payload: RemoveRequest, request: Request, site_id: str = _Site,
                           link_id: str = _Link) -> dict[str, Any]:
        return _write(request, site_id, payload.reason, lambda store, reason, key: store.remove(
            link_id=link_id, reason=reason, expected_revision=payload.expected_revision, idempotency_key=key))

    return router
