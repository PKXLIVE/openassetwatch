"""Protected routes for remediation notifications (EXPERIMENTAL).

Every route takes the operator session; the shared administrative token is
never a credential and is refused as ambiguous next to a session. Reads need
``work.read`` on the site; recipient lists need the administrator permission
``policies.manage`` and audit needs ``audit.read``. Every POST needs a trusted
Origin and the session's CSRF token; settings, recipients, retries and
dispatch are administrator actions with recent authentication, re-authorized
inside the writing transaction. A site the operator cannot see is refused
exactly like a missing one. Responses are never cached.

Only the explicitly fake transport can be wired; without it dispatch is
refused and deliveries stay visible in the outbox.
"""

from __future__ import annotations

from typing import Annotated, Any, Callable, Literal

from fastapi import APIRouter, Depends, Path, Query, Request

from .operator_access import OperatorAccessError
from .operator_access_api import (
    mark_protected_request,
    operator_admin_read,
    operator_read_sites,
    operator_site_admin_post,
    operator_site_done,
    operator_site_post,
    operator_site_reconfirm,
    site_visible,
)
from .remediation_notification_contracts import (
    DELIVERY_ID_PATTERN,
    MAX_SITE_ID_LENGTH,
    RECIPIENT_ID_PATTERN,
    DispatchRequest,
    PreviewRequest,
    RecipientAddRequest,
    RecipientRemoveRequest,
    RetryRequest,
    SettingsUpdateRequest,
)
from .remediation_notification_render import render, sample_facts, sanitize_facts
from .remediation_notification_store import READ_PERMISSION, SqlRemediationNotificationStore
from .remediation_notification_transport import require_fake_transport

MANAGE_PERMISSION = "policies.manage"
AUDIT_PERMISSION = "audit.read"
SITE_PATH = r"^[A-Za-z0-9._-]+$"
BASE = "/sites/{site_id}/remediation-notifications"

SiteId = Annotated[str, Path(min_length=1, max_length=MAX_SITE_ID_LENGTH, pattern=SITE_PATH)]


def _strict_query(request: Request, allowed: frozenset[str]) -> None:
    keys = [key for key, _ in request.query_params.multi_items()]
    if any(key not in allowed for key in keys) or len(keys) != len(set(keys)):
        raise OperatorAccessError(400, "invalid_query", "unsupported query parameters")


def build_remediation_notification_router(
    *, transport: object | None = None,
    store_factory: Callable[..., SqlRemediationNotificationStore] | None = None,
) -> APIRouter:
    """Build the routes. ``transport`` must be None or ``FakeNotificationTransport``."""

    fake = require_fake_transport(transport)
    factory = store_factory or SqlRemediationNotificationStore
    router = APIRouter(prefix="/api/v1", dependencies=[Depends(mark_protected_request)])

    def site_read(request: Request, site_id: str, operation: Callable[..., Any],
                  allowed: frozenset[str] = frozenset()) -> Any:
        with operator_read_sites(request, READ_PERMISSION) as sites:
            if not site_visible(sites, site_id):
                raise OperatorAccessError(404, None, "site not found")
            _strict_query(request, allowed)
            # Only an administrator session (sites is None) holds the recipient-management permission.
            return operation(factory(), sites is None)

    def admin_read(request: Request, permission: str, operation: Callable[[SqlRemediationNotificationStore], Any],
                   allowed: frozenset[str] = frozenset()) -> Any:
        with operator_admin_read(request, permission):
            _strict_query(request, allowed)
            return operation(factory())

    def admin_write(request: Request, site_id: str,
                    operation: Callable[[SqlRemediationNotificationStore], Any]) -> Any:
        context = operator_site_admin_post(request, MANAGE_PERMISSION, site_id)
        _strict_query(request, frozenset())
        result = operation(factory(operator_context=context))
        operator_site_done(context)
        return result

    @router.get(BASE + "/settings")
    def read_settings(request: Request, site_id: SiteId) -> dict[str, Any]:
        view = site_read(request, site_id, lambda store, _manage: store.settings(site_id))
        return {**view, "transport": "fake" if fake is not None else "disabled"}

    @router.post(BASE + "/settings")
    def update_settings(body: SettingsUpdateRequest, request: Request, site_id: SiteId) -> dict[str, Any]:
        view = admin_write(request, site_id, lambda store: store.update_settings(site_id, body))
        return {**view, "transport": "fake" if fake is not None else "disabled"}

    @router.get(BASE + "/recipients")
    def read_recipients(request: Request, site_id: SiteId) -> dict[str, Any]:
        return admin_read(request, MANAGE_PERMISSION, lambda store: store.recipients(site_id))

    @router.post(BASE + "/recipients", status_code=201)
    def add_recipient(body: RecipientAddRequest, request: Request, site_id: SiteId) -> dict[str, Any]:
        return admin_write(request, site_id, lambda store: store.add_recipient(site_id, body))

    @router.post(BASE + "/recipients/{recipient_id}/remove")
    def remove_recipient(body: RecipientRemoveRequest, request: Request, site_id: SiteId,
                         recipient_id: str = Path(..., pattern=RECIPIENT_ID_PATTERN)) -> dict[str, Any]:
        return admin_write(request, site_id,
                           lambda store: store.remove_recipient(site_id, recipient_id, body.expected_revision))

    @router.get(BASE + "/events")
    def read_events(request: Request, site_id: SiteId, limit: int = Query(50, ge=1, le=200),
                    offset: int = Query(0, ge=0, le=10_000)) -> dict[str, Any]:
        return site_read(request, site_id,
                         lambda store, _manage: store.list_events(site_id, limit=limit, offset=offset),
                         frozenset({"limit", "offset"}))

    @router.get(BASE + "/deliveries")
    def read_deliveries(request: Request, site_id: SiteId,
                        status: Literal["pending", "delivering", "delivered", "dead", "cancelled"] | None = None,
                        limit: int = Query(50, ge=1, le=200),
                        offset: int = Query(0, ge=0, le=10_000)) -> dict[str, Any]:
        return site_read(request, site_id,
                         lambda store, manage: store.list_deliveries(site_id, status=status, limit=limit,
                                                                     offset=offset, reveal_recipients=manage),
                         frozenset({"status", "limit", "offset"}))

    @router.get(BASE + "/audit")
    def read_audit(request: Request, site_id: SiteId, limit: int = Query(100, ge=1, le=200),
                   offset: int = Query(0, ge=0, le=10_000)) -> dict[str, Any]:
        return admin_read(request, AUDIT_PERMISSION,
                          lambda store: store.list_audit(site_id, limit=limit, offset=offset),
                          frozenset({"limit", "offset"}))

    @router.post(BASE + "/preview")
    def preview(body: PreviewRequest, request: Request, site_id: SiteId) -> dict[str, Any]:
        context = operator_site_post(request, READ_PERMISSION, site_id)
        _strict_query(request, frozenset())
        store = factory()
        if body.event_id is not None:
            event = store.event_for_preview(site_id, body.event_id)
            event_type, facts, redactions, source = (event["event_type"], dict(event["facts"]),
                                                     list(event["redactions"]), "recorded")
        else:
            event_type = body.event_type
            facts, redactions = sanitize_facts(event_type, sample_facts(event_type))
            source = "sample"
        rendered = render(event_type, facts, site_id=site_id)
        result = {"site_id": site_id, "event_type": event_type, "source": source, "redactions": redactions,
                  # Who and how many receive notifications is administrator-only, like the recipient list.
                  "eligible_recipients": store.eligible_recipient_count(site_id) if context["administrator"] else None,
                  **rendered}
        # Disclose only if the same session still holds read access to the site.
        operator_site_reconfirm(request, context, READ_PERMISSION)
        operator_site_done(context)
        return result

    @router.post(BASE + "/deliveries/{delivery_id}/retry")
    def retry(body: RetryRequest, request: Request, site_id: SiteId,
              delivery_id: str = Path(..., pattern=DELIVERY_ID_PATTERN)) -> dict[str, Any]:
        return admin_write(request, site_id,
                           lambda store: store.retry_delivery(site_id, delivery_id, body.expected_attempts))

    @router.post(BASE + "/dispatch")
    def dispatch(body: DispatchRequest, request: Request, site_id: SiteId) -> dict[str, Any]:
        def run(store: SqlRemediationNotificationStore) -> dict[str, Any]:
            if fake is None:
                raise OperatorAccessError(409, "transport_disabled", "no notification transport is enabled")
            return store.dispatch(site_id, fake, limit=body.limit)

        return admin_write(request, site_id, run)

    return router
