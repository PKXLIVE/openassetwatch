"""Site-scoped operator API for web page monitoring (EXPERIMENTAL; mounted in app.main).

Reads need ``exposure.read`` and ``scope.read`` on the site and are checked
again after the answer is prepared; a site the operator cannot see is 404
like a missing one. Writes need ``exposure.manage`` and ``scope.read`` through
the site POST gate (one session, trusted origin, CSRF), are rechecked inside
the store's write transaction, and take the actor from the session only.
The application bounds each body before routing (``MAX_BODY_BYTES`` for
recording a capture, the shared site limit for every other write) and sends
every response on these paths with no-store; a route parses its body only
after authorization. Nothing here fetches a URL.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Callable

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ValidationError
from sqlalchemy.exc import ProgrammingError, SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from .operator_access import OperatorAccessError
from .operator_access_api import (
    operator_read_sites,
    operator_site_done,
    operator_site_post,
    operator_site_reconfirm,
    site_visible,
)
from .web_monitoring_contracts import (
    WebMonitoringCaptureRequest,
    WebMonitoringMutationResponse,
    WebMonitoringRevisionRequest,
    WebMonitoringWatchCreateRequest,
    WebMonitoringWatchList,
    WebMonitoringWatchView,
)
from .web_monitoring_store import READ_PERMISSIONS, WRITE_PERMISSIONS, WebMonitoringError

PREFIX = "/api/v1/sites/{site_id}/web-monitoring"
MAX_BODY_BYTES = 1_048_576
NO_STORE = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
_WATCH_ID = re.compile(r"wmw_[0-9a-f]{32}")
_CAPTURE_ID = re.compile(r"wmc_[0-9a-f]{32}")
_NUMBER = re.compile(r"[0-9]{1,5}")


def _refuse(status: int, code: str | None, detail: str) -> OperatorAccessError:
    return OperatorAccessError(status, code, detail)


def _store_call(operation: Callable[[], Any]) -> Any:
    try:
        return operation()
    except WebMonitoringError as exc:
        raise _refuse(exc.status, exc.code, exc.detail) from None
    except ProgrammingError as exc:
        if getattr(exc.orig, "pgcode", None) == "42P01":
            raise _refuse(503, "web_monitoring_unavailable", "web monitoring is not available") from None
        raise _refuse(503, "store_unavailable", "web monitoring storage is unavailable") from None
    except SQLAlchemyError:
        raise _refuse(503, "store_unavailable", "web monitoring storage is unavailable") from None


def _visible(request: Request, site_id: str) -> bool:
    """Whether the session may read the site now, with every read permission."""

    with operator_read_sites(request, READ_PERMISSIONS[0]) as first:
        with operator_read_sites(request, READ_PERMISSIONS[1]) as second:
            return site_visible(first, site_id) and site_visible(second, site_id)


def _query(request: Request, allowed: set[str]) -> dict[str, str]:
    names = [name for name, _ in request.query_params.multi_items()]
    if any(name not in allowed for name in names) or len(names) != len(set(names)):
        raise _refuse(400, "invalid_query", "unsupported or repeated query parameter")
    return dict(request.query_params)


def _bounded_int(value: str | None, default: int, low: int, high: int) -> int:
    if value is None:
        return default
    if not _NUMBER.fullmatch(value) or not low <= int(value) <= high:
        raise _refuse(400, "invalid_query", "invalid paging parameter")
    return int(value)


def _reply(model: type[BaseModel], value: Any, status: int = 200) -> JSONResponse:
    return JSONResponse(content=model.model_validate(value).model_dump(mode="json"), status_code=status,
                        headers=NO_STORE)


def build_web_monitoring_router(*, store: Any = None, exposure_store: Any = None) -> APIRouter:
    if store is None:
        from .web_monitoring_store import SqlWebMonitoringStore

        store = SqlWebMonitoringStore()
    if exposure_store is None:
        from .exposure_evidence_store import SqlExposureEvidenceStore

        exposure_store = SqlExposureEvidenceStore()
    router = APIRouter()

    def exposure_context(site_id: str, watch: dict[str, Any], as_of: datetime | None) -> dict[str, Any] | None:
        if watch.get("asset_id") is None:
            return None
        context = {"source": "exposure-evidence", "asset_id": watch["asset_id"], "service_key": watch["service_key"],
                   "available": False, "exposure_state": None, "reason_codes": [], "derivation_version": None}
        try:
            derived = exposure_store.service_exposure(site_id, asset_id=watch["asset_id"], protocol="tcp",
                                                      port=watch["port"], as_of=as_of)
        except (SQLAlchemyError, ValueError):
            derived = None
        if (derived is not None and derived.get("site_id") == site_id
                and derived.get("asset_id") == watch["asset_id"] and derived.get("service_key") == watch["service_key"]):
            context.update(available=True, exposure_state=derived["exposure_state"],
                           reason_codes=list(derived["reason_codes"]),
                           derivation_version=derived.get("derivation_version"))
        return context

    @router.get(PREFIX + "/watches")
    def list_watches(site_id: str, request: Request) -> JSONResponse:
        if not _visible(request, site_id):
            raise _refuse(404, None, "site not found")
        query = _query(request, {"limit", "offset"})
        limit = _bounded_int(query.get("limit"), 50, 1, 200)
        offset = _bounded_int(query.get("offset"), 0, 0, 10_000)
        listing = _store_call(lambda: store.list_watches(site_id, limit=limit, offset=offset))
        if listing is None or not _visible(request, site_id):
            raise _refuse(404, None, "site not found")
        return _reply(WebMonitoringWatchList, listing)

    @router.get(PREFIX + "/watches/{watch_id}")
    def watch_detail(site_id: str, watch_id: str, request: Request) -> JSONResponse:
        if not _visible(request, site_id):
            raise _refuse(404, None, "watch not found")
        query = _query(request, {"as_of"})
        if not _WATCH_ID.fullmatch(watch_id):
            raise _refuse(404, None, "watch not found")
        as_of = None
        if "as_of" in query:
            try:
                as_of = datetime.fromisoformat(query["as_of"])
            except ValueError:
                raise _refuse(400, "invalid_cutoff", "as_of must be an ISO 8601 time") from None
            if as_of.tzinfo is None or as_of.utcoffset() is None:
                raise _refuse(400, "invalid_cutoff", "as_of must include a timezone")
        view = _store_call(lambda: store.watch_view(site_id, watch_id, as_of=as_of, include_asset_binding=True))
        if view is None:
            raise _refuse(404, None, "watch not found")
        # Exposure is a separate store transaction, so re-confirm the authoritative
        # host/asset and scope approval after this potentially slow call. If a scope
        # or watch changed, return only the fresh watch view and withhold context.
        def eligible(candidate: dict[str, Any]) -> bool:
            return (candidate.get("asset_host_bound") is True and candidate.get("scope_approval_start") is not None
                    and candidate["watch"]["asset_id"] is not None and candidate["scope"]["current"]
                    and candidate["integrity_state"] == "consistent")

        context = None
        if eligible(view):
            context = exposure_context(site_id, view["watch"], as_of)
            confirmed = _store_call(lambda: store.watch_view(site_id, watch_id, as_of=as_of, include_asset_binding=True))
            if confirmed is None:
                raise _refuse(404, None, "watch not found")
            if (not eligible(confirmed) or confirmed["watch"] != view["watch"] or confirmed["scope"] != view["scope"]
                    or confirmed["scope_approval_start"] != view["scope_approval_start"]):
                context = None
            view = confirmed
        view = {key: value for key, value in view.items() if key not in ("asset_host_bound", "scope_approval_start")}
        view["exposure_context"] = context
        # Disclose only if the session still may read the site.
        if not _visible(request, site_id):
            raise _refuse(404, None, "watch not found")
        return _reply(WebMonitoringWatchView, view)

    async def write(request: Request, site_id: str, model: type[BaseModel] | None,
                    call: Callable[[Any, dict[str, Any]], Any], *, identifier: tuple[re.Pattern, str] | None = None,
                    created: Callable[[dict[str, Any]], bool] = lambda _: False) -> JSONResponse:
        context = await run_in_threadpool(operator_site_post, request, WRITE_PERMISSIONS[0], site_id)
        await run_in_threadpool(operator_site_reconfirm, request, context, WRITE_PERMISSIONS[1])
        if identifier is not None and not identifier[0].fullmatch(identifier[1]):
            raise _refuse(404, None, "not found")
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            raise _refuse(415, "unsupported_media_type", "expected JSON")
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > MAX_BODY_BYTES:
                raise _refuse(413, "too_large", "request body too large")
            body.extend(chunk)
        try:
            payload = model.model_validate_json(bytes(body)) if model is not None else None
        except ValidationError:
            raise _refuse(422, "invalid_request", "the request does not match the contract") from None
        operator = {"operator_id": context["operator_id"], "session_id": context["session_id"],
                    "administrator": bool(context["administrator"])}
        result = await run_in_threadpool(_store_call, lambda: call(payload, operator))
        for permission in WRITE_PERMISSIONS:
            await run_in_threadpool(operator_site_reconfirm, request, context, permission)
        await run_in_threadpool(operator_site_done, context)
        return _reply(WebMonitoringMutationResponse, result, 201 if created(result) else 200)

    @router.post(PREFIX + "/watches")
    async def create_watch(site_id: str, request: Request) -> JSONResponse:
        return await write(request, site_id, WebMonitoringWatchCreateRequest,
                           lambda body, op: store.create_watch(site_id, url=body.url, source=body.source,
                                                               asset_id=body.asset_id, reason=body.reason,
                                                               operator=op),
                           created=lambda _: True)

    def toggle(enabled: bool):
        async def route(site_id: str, watch_id: str, request: Request) -> JSONResponse:
            return await write(request, site_id, WebMonitoringRevisionRequest,
                               lambda body, op: store.set_enabled(site_id, watch_id, enabled=enabled,
                                                                  expected_revision=body.expected_revision,
                                                                  reason=body.reason, operator=op),
                               identifier=(_WATCH_ID, watch_id))
        return route

    router.add_api_route(PREFIX + "/watches/{watch_id}/pause", toggle(False), methods=["POST"])
    router.add_api_route(PREFIX + "/watches/{watch_id}/resume", toggle(True), methods=["POST"])

    @router.post(PREFIX + "/watches/{watch_id}/captures")
    async def record_capture(site_id: str, watch_id: str, request: Request) -> JSONResponse:
        return await write(request, site_id, WebMonitoringCaptureRequest,
                           lambda body, op: store.record_capture(site_id, watch_id, raw=body.as_raw(), operator=op),
                           identifier=(_WATCH_ID, watch_id), created=lambda result: not result["replayed"])

    @router.post(PREFIX + "/captures/{capture_id}/withdraw")
    async def withdraw_capture(site_id: str, capture_id: str, request: Request) -> JSONResponse:
        return await write(request, site_id, WebMonitoringRevisionRequest,
                           lambda body, op: store.withdraw_capture(site_id, capture_id,
                                                                   expected_revision=body.expected_revision,
                                                                   reason=body.reason, operator=op),
                           identifier=(_CAPTURE_ID, capture_id))

    return router
