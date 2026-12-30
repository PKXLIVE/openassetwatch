"""Site-scoped operator API for router connectors (EXPERIMENTAL; mounted in app.main).

Reads need ``inventory.read`` on the site and are checked again before the answer is disclosed; a site the
operator cannot see answers 404 like a missing connector. Every change needs ``ingestion.manage`` on exactly one
site through the site POST gate (one operator session, trusted origin, CSRF token), is checked again before the
answer is disclosed, and takes the actor from the session only. The shared administrative token is never a
credential here. Every answer is ``no-store``.

Account identifiers and verification codes are accepted only in request bodies, passed to the provider and
discarded; they never appear in responses, events, logs or errors.
"""

from __future__ import annotations

import logging
import os
import re
import threading
from typing import Any, Callable, Literal

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.exc import ProgrammingError, SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from .operator_access import OperatorAccessError
from .operator_access_api import (
    operator_read_sites,
    operator_site_done,
    operator_site_post,
    operator_site_reconfirm,
    record_site_action,
    site_visible,
)
from .router_connectors_store import RouterConnectorError, RouterConnectorStore

LOGGER = logging.getLogger(__name__)
PREFIX = "/api/v1/sites/{site_id}/router-connectors"
READ_PERMISSION = "inventory.read"
WRITE_PERMISSION = "ingestion.manage"
MAX_BODY_BYTES = 4096
NO_STORE = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
_CONNECTOR_ID = re.compile(r"rtc_[0-9a-f]{32}")
SCHEDULER_ENV = "OPENASSETWATCH_ROUTER_CONNECTOR_SCHEDULER"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class StartRequest(_Strict):
    provider: str = Field(..., min_length=2, max_length=32, pattern=r"^[a-z][a-z0-9-]{1,31}$")
    login: str = Field(..., min_length=3, max_length=254)


class ReconnectRequest(_Strict):
    login: str = Field(..., min_length=3, max_length=254)


class VerifyRequest(_Strict):
    code: str = Field(..., min_length=4, max_length=10, pattern=r"^[0-9]{4,10}$")


class NetworkRequest(_Strict):
    network_ref: str = Field(..., min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._:-]{1,64}$")


class EmptyRequest(_Strict):
    confirm: Literal[True] = True


def _refuse(status: int, code: str | None, detail: str) -> OperatorAccessError:
    return OperatorAccessError(status, code, detail)


def _store_call(operation: Callable[[], Any]) -> Any:
    try:
        return operation()
    except RouterConnectorError as exc:
        raise _refuse(exc.status, exc.code, exc.detail) from None
    except ProgrammingError as exc:
        if getattr(exc.orig, "pgcode", None) == "42P01":
            raise _refuse(503, "router_connectors_unavailable", "router connectors are not available") from None
        raise _refuse(503, "store_unavailable", "router connector storage is unavailable") from None
    except SQLAlchemyError:
        raise _refuse(503, "store_unavailable", "router connector storage is unavailable") from None


def _reply(value: Any, status: int = 200) -> JSONResponse:
    return JSONResponse(content=value, status_code=status, headers=NO_STORE)


def _visible(request: Request, site_id: str) -> bool:
    with operator_read_sites(request, "inventory.read") as sites:
        return site_visible(sites, site_id)


def build_router_connectors_router(*, store: RouterConnectorStore | None = None) -> APIRouter:
    store = store or RouterConnectorStore()
    router = APIRouter()

    @router.get("/api/v1/router-connectors/providers")
    def providers(request: Request) -> JSONResponse:
        # Any operator who can read inventory somewhere may see which providers this deployment offers.
        with operator_read_sites(request, "inventory.read") as sites:
            if sites is not None and not sites:
                raise _refuse(403, "permission_denied", "this action is not allowed")
            return _reply({"providers": store.providers()})

    @router.get(PREFIX)
    def list_connectors(site_id: str, request: Request) -> JSONResponse:
        if not _visible(request, site_id):
            raise _refuse(404, None, "site not found")
        items = _store_call(lambda: store.list((site_id,)))
        if not _visible(request, site_id):
            raise _refuse(404, None, "site not found")
        return _reply({"site_id": site_id, "connectors": items})

    @router.get(PREFIX + "/{connector_id}")
    def connector_detail(site_id: str, connector_id: str, request: Request) -> JSONResponse:
        if not _visible(request, site_id):
            raise _refuse(404, None, "router connector not found")
        if not _CONNECTOR_ID.fullmatch(connector_id):
            raise _refuse(404, None, "router connector not found")
        connector = _store_call(lambda: store.get(site_id, connector_id))
        snapshot = _store_call(lambda: store.latest_snapshot(site_id, connector_id))
        if not _visible(request, site_id):
            raise _refuse(404, None, "router connector not found")
        return _reply({"connector": connector, "latest_snapshot": snapshot})

    async def write(request: Request, site_id: str, model: type[BaseModel], action: str,
                    call: Callable[[Any, str], Any], *, connector_id: str | None = None, status: int = 200) -> JSONResponse:
        context = await run_in_threadpool(operator_site_post, request, WRITE_PERMISSION, site_id)
        if connector_id is not None and not _CONNECTOR_ID.fullmatch(connector_id):
            raise _refuse(404, None, "router connector not found")
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            raise _refuse(415, "unsupported_media_type", "expected JSON")
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > MAX_BODY_BYTES:
                raise _refuse(413, "too_large", "request body too large")
            body.extend(chunk)
        try:
            payload = model.model_validate_json(bytes(body) or b"{}")
        except ValidationError:
            # The validation detail could echo the identifier or code, so it is never returned.
            raise _refuse(422, "invalid_request", "the request does not match the contract") from None
        actor = str(context["operator_id"])
        try:
            result = await run_in_threadpool(_store_call, lambda: call(payload, actor))
        except OperatorAccessError as exc:
            await run_in_threadpool(record_site_action, request, context, event_type="router-connector-" + action,
                                    outcome="refused", reason=str(exc.code or "refused"))
            raise
        await run_in_threadpool(record_site_action, request, context, event_type="router-connector-" + action,
                                outcome="succeeded", reason=action)
        await run_in_threadpool(operator_site_reconfirm, request, context, WRITE_PERMISSION)
        operator_site_done(context)
        return _reply(result, status)

    @router.post(PREFIX)
    async def start(site_id: str, request: Request) -> JSONResponse:
        return await write(request, site_id, StartRequest, "sign-in",
                           lambda p, actor: {"connector": store.start(site_id=site_id, provider_id=p.provider,
                                                                      login=p.login, actor=actor)}, status=201)

    @router.post(PREFIX + "/{connector_id}/verify")
    async def verify(site_id: str, connector_id: str, request: Request) -> JSONResponse:
        return await write(request, site_id, VerifyRequest, "verify",
                           lambda p, actor: {"connector": store.verify(site_id=site_id, connector_id=connector_id,
                                                                       code=p.code, actor=actor)},
                           connector_id=connector_id)

    @router.post(PREFIX + "/{connector_id}/networks")
    async def networks(site_id: str, connector_id: str, request: Request) -> JSONResponse:
        # A POST because it calls the provider with the stored session; it changes nothing.
        return await write(request, site_id, EmptyRequest, "list-networks",
                           lambda p, actor: {"networks": store.networks(site_id=site_id, connector_id=connector_id,
                                                                        actor=actor)},
                           connector_id=connector_id)

    @router.post(PREFIX + "/{connector_id}/network")
    async def select_network(site_id: str, connector_id: str, request: Request) -> JSONResponse:
        return await write(request, site_id, NetworkRequest, "select-network",
                           lambda p, actor: {"connector": store.select_network(
                               site_id=site_id, connector_id=connector_id, network_ref=p.network_ref, actor=actor)},
                           connector_id=connector_id)

    @router.post(PREFIX + "/{connector_id}/sync")
    async def sync(site_id: str, connector_id: str, request: Request) -> JSONResponse:
        return await write(request, site_id, EmptyRequest, "sync",
                           lambda p, actor: {"connector": store.sync_now(site_id=site_id, connector_id=connector_id,
                                                                         actor=actor)},
                           connector_id=connector_id)

    @router.post(PREFIX + "/{connector_id}/reconnect")
    async def reconnect(site_id: str, connector_id: str, request: Request) -> JSONResponse:
        def call(p: Any, actor: str) -> dict[str, Any]:
            current = store.get(site_id, connector_id)
            return {"connector": store.start(site_id=site_id, provider_id=current["provider"], login=p.login,
                                             actor=actor, connector_id=connector_id)}

        return await write(request, site_id, ReconnectRequest, "reconnect", call, connector_id=connector_id)

    @router.post(PREFIX + "/{connector_id}/disconnect")
    async def disconnect(site_id: str, connector_id: str, request: Request) -> JSONResponse:
        return await write(request, site_id, EmptyRequest, "disconnect",
                           lambda p, actor: {"connector": store.disconnect(site_id=site_id, connector_id=connector_id,
                                                                           actor=actor)},
                           connector_id=connector_id)

    return router


class RouterConnectorScheduler:
    """Collects due connectors off the event loop. Runs only when the deployment offers at least one provider and
    the scheduler is not disabled (``OPENASSETWATCH_ROUTER_CONNECTOR_SCHEDULER=0``). Each connector's own interval
    (at least five minutes), the shared claim and exponential backoff bound provider traffic."""

    POLL_SECONDS = 30.0

    def __init__(self, store: RouterConnectorStore | None = None) -> None:
        self._store = store or RouterConnectorStore()
        self._stopping = threading.Event()
        self._thread: threading.Thread | None = None

    @classmethod
    def from_environment(cls) -> "RouterConnectorScheduler | None":
        if os.getenv(SCHEDULER_ENV, "1").strip() == "0":
            return None
        try:
            from .router_connectors import registry

            if not registry().providers:
                return None
        except Exception as exc:
            LOGGER.error("router connector providers failed to load: %s", type(exc).__name__)
            return None
        return cls()

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="router-connector-scheduler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stopping.set()
        if self._thread is not None:
            self._thread.join(30.0)

    def _run(self) -> None:
        while not self._stopping.wait(self.POLL_SECONDS):
            try:
                self._store.run_due()
            except Exception as exc:  # Recorded per connector; the next pass retries.
                LOGGER.warning("router connector pass failed safely: %s", type(exc).__name__)
