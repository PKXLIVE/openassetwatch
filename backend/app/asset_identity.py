"""Protected, read-only, site-scoped routes that resolve an OpenAssetWatch asset GUID.

Each read needs the existing ``inventory.read`` permission on the named site and runs in one REPEATABLE READ
snapshot. A GUID or asset ID that belongs to another site is answered exactly like one that does not exist.
Nothing here issues, changes, merges or retires an identity: GUIDs are issued by the database on asset creation,
and merges stay with the governed duplicate review.
"""

from __future__ import annotations

from typing import Any, Callable

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text

from . import asset_identity_store as store
from . import database
from .asset_identity_contracts import AssetIdentityError
from .operator_access_api import operator_read_sites, site_visible

READ_PERMISSION = "inventory.read"
_NO_STORE = {"Cache-Control": "private, no-store"}


def _refusal(error: AssetIdentityError) -> JSONResponse:
    return JSONResponse({"detail": error.detail, "code": error.code}, status_code=error.status, headers=_NO_STORE)


def _read(request: Request, site_id: str, permissions: tuple[str, ...],
          operation: Callable[[Any], Any]) -> JSONResponse:
    """A site read: every permission on the site, in one REPEATABLE READ snapshot."""

    try:
        if not 1 <= len(site_id) <= 128:
            raise AssetIdentityError(404, "site_not_found", "site not found")
        for permission in permissions:
            with operator_read_sites(request, permission) as sites:
                if not site_visible(sites, site_id):
                    raise AssetIdentityError(404, "site_not_found", "site not found")
        with database.get_engine().execution_options(isolation_level="REPEATABLE READ").begin() as connection:
            if connection.execute(text("SELECT 1 FROM sites WHERE site_id = :s"), {"s": site_id}).scalar() is None:
                raise AssetIdentityError(404, "site_not_found", "site not found")
            result = operation(connection)
    except AssetIdentityError as error:
        return _refusal(error)
    return JSONResponse(result, headers=_NO_STORE)


def build_asset_identity_router() -> APIRouter:
    router = APIRouter()
    base = "/api/v1/sites/{site_id}/asset-identities"

    @router.get(base)
    # The asset ID is validated by the store after the site check, so an empty, oversized or missing value is the
    # same fixed not-found reply as an unknown asset and is never echoed back.
    def identity_by_asset(site_id: str, request: Request, asset_id: str | None = Query(None)):
        return _read(request, site_id, (READ_PERMISSION,),
                     lambda c: store.identity_by_asset(c, site_id, asset_id))

    @router.get(base + "/{asset_guid}")
    def identity_by_guid(site_id: str, asset_guid: str, request: Request):
        return _read(request, site_id, (READ_PERMISSION,),
                     lambda c: store.identity_by_guid(c, site_id, asset_guid))

    return router
