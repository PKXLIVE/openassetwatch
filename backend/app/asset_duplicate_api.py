"""Protected site-scoped routes for duplicate candidates and reviewed identity merges.

Reads need ``inventory.read`` on the site (previews and merge records also
``findings.read``). Every write needs the administrator ``identity.manage``
permission on one named site with the session CSRF token and a trusted origin;
merge and revert also need recent authentication. No route merges
automatically. Writes run at READ COMMITTED behind the site's duplicate lock,
taken as each transaction's first statement (see asset_duplicate_store). Registration in ``main.py`` is a shared change proposed to WORK.
"""

from __future__ import annotations

from typing import Any, Callable

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, OperationalError

from . import asset_duplicate_store as store
from . import database
from .operator_access_api import (
    operator_read_sites,
    operator_site_admin_post,
    operator_site_done,
    operator_site_post,
    operator_site_reconfirm,
    site_visible,
)

WRITE_PERMISSION = "identity.manage"
READ_PERMISSION = "inventory.read"
_NO_STORE = {"Cache-Control": "private, no-store"}
# Constraint names whose violation is a concurrent-change conflict, never a server defect.
_CONFLICT_CONSTRAINTS = frozenset({
    "uq_asset_identity_merges_active_retired", "asset_identity_merges_site_id_idempotency_key_key",
    "asset_identity_merges_pkey", "asset_duplicate_candidates_pkey",
    "asset_duplicate_candidates_site_id_asset_a_asset_b_key",
})


class ReviewCommand(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_revision: int = Field(ge=1, le=1_000_000, strict=True)
    reason: str | None = Field(default=None, max_length=500)


class MergeCommand(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_revision: int = Field(ge=1, le=1_000_000, strict=True)
    survivor_asset_id: str = Field(min_length=1, max_length=160)
    preview_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    idempotency_key: str = Field(pattern=r"^[A-Za-z0-9._:-]{16,80}$")
    acknowledge_conflicts: StrictBool = False
    reason: str = Field(min_length=1, max_length=500)


class RevertCommand(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_revision: int = Field(ge=1, le=2, strict=True)
    reason: str = Field(min_length=1, max_length=500)


def _refusal(error: store.AssetDuplicateError) -> JSONResponse:
    body: dict[str, Any] = {"detail": error.detail, "code": error.code}
    if error.reasons:
        body["reasons"] = list(error.reasons)
    return JSONResponse(body, status_code=error.status, headers=_NO_STORE)


def _ok(result: Any) -> JSONResponse:
    return JSONResponse(result, headers=_NO_STORE)


def _site(site_id: str) -> None:
    if not 1 <= len(site_id) <= 128:
        raise store.AssetDuplicateError(404, "site_not_found", "site not found")


def _read(request: Request, site_id: str, permissions: tuple[str, ...],
          operation: Callable[[Any], Any]) -> JSONResponse:
    """A site read: every permission on the site, in one REPEATABLE READ snapshot."""

    try:
        _site(site_id)
        for permission in permissions:
            with operator_read_sites(request, permission) as sites:
                if not site_visible(sites, site_id):
                    raise store.AssetDuplicateError(404, "site_not_found", "site not found")
        with database.get_engine().execution_options(isolation_level="REPEATABLE READ").begin() as connection:
            if connection.execute(text("SELECT 1 FROM sites WHERE site_id = :s"), {"s": site_id}).scalar() is None:
                raise store.AssetDuplicateError(404, "site_not_found", "site not found")
            result = operation(connection)
    except store.AssetDuplicateError as error:
        return _refusal(error)
    return _ok(result)


def _write(request: Request, site_id: str, operation: Callable[[Any, dict], Any], *,
           recent: bool = False) -> JSONResponse:
    gate = operator_site_admin_post if recent else operator_site_post
    try:
        _site(site_id)
        context = gate(request, WRITE_PERMISSION, site_id)
        try:
            with database.get_engine().execution_options(isolation_level="READ COMMITTED").begin() as connection:
                result = operation(connection, context)
                # The decision commits only if the same session still holds the permission.
                operator_site_reconfirm(request, context, WRITE_PERMISSION)
        except OperationalError as exc:
            if getattr(exc.orig, "pgcode", None) != "40001":
                raise
            # A serializable write lost its snapshot. Never replay a review decision.
            raise store.AssetDuplicateError(409, "revision_conflict", "concurrent change; review again") from None
        except IntegrityError as exc:
            constraint = getattr(getattr(exc.orig, "diag", None), "constraint_name", None)
            if constraint not in _CONFLICT_CONSTRAINTS:
                raise
            raise store.AssetDuplicateError(409, "revision_conflict", "concurrent change; review again") from None
    except store.AssetDuplicateError as error:
        return _refusal(error)
    operator_site_done(context)
    return _ok(result)


def build_asset_duplicate_router() -> APIRouter:
    router = APIRouter()
    base = "/api/v1/sites/{site_id}/asset-duplicates"

    @router.get(base)
    def candidates(site_id: str, request: Request, state: str = Query("open", max_length=12),
                   limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0, le=100000)):
        return _read(request, site_id, (READ_PERMISSION,),
                     lambda c: store.list_candidates(c, site_id, state=state, limit=limit, offset=offset))

    @router.post(base + "/refresh")
    def refresh(site_id: str, request: Request):
        return _write(request, site_id, lambda c, ctx: store.refresh(c, site_id, actor=ctx["operator_id"]))

    @router.get(base + "/events")
    def events(site_id: str, request: Request, limit: int = Query(50, ge=1, le=200),
               before: int | None = Query(None, ge=1)):
        return _read(request, site_id, (READ_PERMISSION,),
                     lambda c: store.list_events(c, site_id, limit=limit, before=before))

    @router.get(base + "/merges")
    def merges(site_id: str, request: Request, asset_id: str | None = Query(None, min_length=1, max_length=160),
               limit: int = Query(50, ge=1, le=200)):
        return _read(request, site_id, (READ_PERMISSION,),
                     lambda c: store.list_merges(c, site_id, asset_id=asset_id, limit=limit))

    @router.get(base + "/merges/{merge_id}")
    def merge_detail(site_id: str, merge_id: str, request: Request):
        return _read(request, site_id, (READ_PERMISSION, "findings.read"),
                     lambda c: store.merge_detail(c, site_id, merge_id))

    @router.post(base + "/merges/{merge_id}/revert")
    def revert(site_id: str, merge_id: str, command: RevertCommand, request: Request):
        return _write(request, site_id, lambda c, ctx: store.revert(
            c, site_id, merge_id, actor=ctx["operator_id"], expected_revision=command.expected_revision,
            reason=command.reason), recent=True)

    @router.get(base + "/{candidate_id}/preview")
    def preview(site_id: str, candidate_id: str, request: Request,
                survivor_asset_id: str = Query(..., min_length=1, max_length=160)):
        return _read(request, site_id, (READ_PERMISSION, "findings.read"),
                     lambda c: store.preview(c, site_id, candidate_id, survivor_asset_id))

    @router.post(base + "/{candidate_id}/dismiss")
    def dismiss(site_id: str, candidate_id: str, command: ReviewCommand, request: Request):
        return _write(request, site_id, lambda c, ctx: store.review(
            c, site_id, candidate_id, actor=ctx["operator_id"], action="dismiss",
            expected_revision=command.expected_revision, reason=command.reason))

    @router.post(base + "/{candidate_id}/restore")
    def restore(site_id: str, candidate_id: str, command: ReviewCommand, request: Request):
        return _write(request, site_id, lambda c, ctx: store.review(
            c, site_id, candidate_id, actor=ctx["operator_id"], action="restore",
            expected_revision=command.expected_revision, reason=command.reason))

    @router.post(base + "/{candidate_id}/merge")
    def merge(site_id: str, candidate_id: str, command: MergeCommand, request: Request):
        return _write(request, site_id, lambda c, ctx: store.merge(
            c, site_id, candidate_id, actor=ctx["operator_id"], expected_revision=command.expected_revision,
            survivor=command.survivor_asset_id, preview_digest=command.preview_digest,
            idempotency_key=command.idempotency_key, acknowledge_conflicts=command.acknowledge_conflicts,
            reason=command.reason), recent=True)

    return router
