"""Operator access routes (accepted Operator Access Contracts, checkpoint 1).

Every route here authenticates with the operator session cookie. The shared
administrative token is never accepted: a request that carries it together
with a session cookie is refused as ambiguous, and one that carries only the
token has no session. Every POST needs a trusted ``Origin``; every POST made
with a session also needs that session's CSRF token, and the login POST needs
the login challenge instead. Refusals return ``{detail, code}``.

Only a request that succeeds counts as activity: the idle expiry is extended
after the route has done its work, never for a refused request, and never for
``GET /auth/session``, which a page may poll for its timer.
"""

from __future__ import annotations

import re
import unicodedata
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from .ai_advisor import ProviderUnavailableError, deployment_advisor
from .operator_access import (
    ABSOLUTE_TIMEOUT,
    CSRF_HEADER,
    HASH_GATE,
    LOGIN_CHALLENGE_LIFETIME,
    LOGIN_COOKIE,
    RECENT_AUTHENTICATION,
    SESSION_COOKIE,
    OperatorAccessError,
    PasswordPolicyError,
    check_password_policy,
    clean_text,
    csrf_matches,
    csrf_token,
    global_permissions,
    hash_password,
    issue_login_challenge,
    login_challenge_matches,
    normalize_username,
    origin_trusted,
    site_permissions,
)
from .operator_access_contracts import (
    AdministratorChangeRequest,
    AdvisorConfiguration,
    AuthEventPage,
    CreateOperatorRequest,
    LoginChallengeResponse,
    LoginRequest,
    OperatorPage,
    OperatorSummary,
    PasswordChangeRequest,
    PasswordResetRequest,
    ReauthenticateRequest,
    SessionList,
    SessionsRevokeRequest,
    SessionView,
    SiteGrantRequest,
    SiteGrantRevokeRequest,
    StatusChangeRequest,
)
from .operator_access_store import SqlOperatorAccessStore, attempt_key

ADMIN_TOKEN_HEADER = "X-OpenAssetWatch-Admin-Token"
_OPERATOR_ID = r"^opr_[0-9a-f]{32}$"
_SESSION_ID = r"^ses_[0-9a-f]{32}$"
_NO_STORE = {"Cache-Control": "no-store"}

router = APIRouter(prefix="/api/v1")


def _store() -> SqlOperatorAccessStore:
    return SqlOperatorAccessStore()


def _wall_clock() -> datetime:
    return datetime.now(timezone.utc)


def operator_access_error_response(_request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, OperatorAccessError)
    body: dict[str, Any] = {"detail": exc.detail}
    if exc.code is not None:
        body["code"] = exc.code
    headers = dict(_NO_STORE)
    if exc.retry_after is not None:
        headers["Retry-After"] = str(exc.retry_after)
    return JSONResponse(status_code=exc.status, content=body, headers=headers)


def _call(operation):
    try:
        return operation()
    except SQLAlchemyError as exc:
        raise OperatorAccessError(500, None, "operator access is unavailable") from exc


# ----- request helpers --------------------------------------------------------


def _client(request: Request) -> str | None:
    if request.client is None or not request.client.host:
        return None
    return request.client.host[:64]


def _user_agent(request: Request) -> str | None:
    value = request.headers.get("user-agent")
    if not value:
        return None
    printable = "".join(char for char in value if unicodedata.category(char) != "Cc")
    return printable[:256] or None


def _single_principal(request: Request) -> None:
    if request.headers.get(ADMIN_TOKEN_HEADER) is not None and SESSION_COOKIE in request.cookies:
        raise OperatorAccessError(400, "ambiguous_principal",
                                  "send either a session or the administrative token, not both")


def _trusted_origin(request: Request) -> None:
    if not origin_trusted(request.headers.get("origin")):
        raise OperatorAccessError(403, "csrf_failed", "request origin is not trusted")


def _session(request: Request, *, during_password_change: bool = False) -> dict[str, Any]:
    """The request's active session. Reading it is not activity; see ``_activity``."""

    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise OperatorAccessError(401, "authentication_required", "sign in to continue")
    context = _call(lambda: _store().resolve_session(token))
    if context is None:
        raise OperatorAccessError(401, "session_expired", "the session has ended; sign in again")
    if context["must_change_password"] and not during_password_change:
        raise OperatorAccessError(403, "password_change_required", "change the temporary password first")
    context["token"] = token
    return context


def _activity(context: dict[str, Any]) -> None:
    """Extend the idle expiry once a request has succeeded.

    Called by each route as its last step, so a refused request never extends
    it. Failing to extend is safe, so a database error here does not fail a
    request whose work is done.
    """

    try:
        _store().record_activity(context["session_id"], context["token"])
    except SQLAlchemyError:
        pass


def _done(context: dict[str, Any], result: Any) -> Any:
    """Record activity for a route that succeeded with ``result``."""

    _activity(context)
    return result


def _csrf(request: Request, context: dict[str, Any]) -> None:
    if not csrf_matches(context["token"], context["csrf_nonce"], request.headers.get(CSRF_HEADER)):
        raise OperatorAccessError(403, "csrf_failed", "missing or stale CSRF token")


def _session_post(request: Request, *, during_password_change: bool = False) -> dict[str, Any]:
    _single_principal(request)
    _trusted_origin(request)
    context = _session(request, during_password_change=during_password_change)
    _csrf(request, context)
    return context


def _administrator(context: dict[str, Any], permission: str) -> None:
    if permission not in global_permissions(bool(context["administrator"])):
        raise OperatorAccessError(403, "permission_denied", "this action is not allowed")


PROTECTED_READ_STATE = "operator_protected_read"


def _protected_read(request: Request) -> None:
    """Mark the request so every response to it, refusals included, is sent with no-store."""

    setattr(request.state, PROTECTED_READ_STATE, True)


class ProtectedReadNoStoreMiddleware:
    """Adds ``Cache-Control: no-store`` to responses for requests a read gate marked.

    Covers successful data, hidden-or-missing ``404`` and validation errors raised
    inside a gate. Public and machine-credential routes are never marked.
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        started = False

        async def stamped(message: dict[str, Any]) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                if scope.get("state", {}).get(PROTECTED_READ_STATE):
                    headers = [(name, value) for name, value in message.get("headers", [])
                               if name.lower() != b"cache-control"]
                    message = {**message, "headers": [*headers, (b"cache-control", b"no-store")]}
            await send(message)

        try:
            await self.app(scope, receive, stamped)
        except Exception:
            # The server's outer error middleware is outside this response stamper.
            # For a marked request only, send one constant no-store fault before
            # any response begins, then re-raise for normal server observability.
            if not started and scope.get("state", {}).get(PROTECTED_READ_STATE):
                await JSONResponse(status_code=500, content={"detail": "internal server error"},
                                   headers={"Cache-Control": "no-store"})(scope, receive, stamped)
            raise


@contextmanager
def operator_read_sites(request: Request, permission: str) -> Iterator[tuple[str, ...] | None]:
    """Yield permitted site IDs. None is reserved for an authenticated administrator."""
    _protected_read(request)
    _single_principal(request)
    context = _session(request)
    if context["administrator"]:
        _administrator(context, permission)
        yield None
    else:
        grants = _call(lambda: _store().view_sites(context["operator_id"], False))
        yield tuple(site["site_id"] for site in grants if permission in site_permissions(site["role"]))
    _activity(context)


def site_visible(site_ids: tuple[str, ...] | None, site_id: str | None) -> bool:
    """Whether a record in ``site_id`` is visible under ``operator_read_sites``.

    A record with no site is visible only to an administrator.
    """

    return site_ids is None or (site_id is not None and site_id in site_ids)


@contextmanager
def operator_admin_read(request: Request, permission: str) -> Iterator[None]:
    """An administrator-only read: the session must hold ``permission`` globally."""

    _protected_read(request)
    _single_principal(request)
    context = _session(request)
    _administrator(context, permission)
    yield
    _activity(context)


def operator_read_held(request: Request) -> None:
    """Default deny for a read that has no accepted permission mapping yet.

    The caller still authenticates first, so an absent or ended session gets
    the usual 401. Every session, administrators included, is then refused,
    and the shared administrative token grants nothing.
    """

    _protected_read(request)
    _single_principal(request)
    _session(request)
    raise OperatorAccessError(403, "permission_denied", "this action is not allowed")


def mark_protected_request(request: Request) -> None:
    """Route dependency: every response, body validation errors included, is sent with no-store."""

    _protected_read(request)


def _site_entitlement(context: dict[str, Any], permission: str, site_id: str) -> None:
    """Refuse unless the session holds ``permission`` on ``site_id``.

    An administrator holds every global permission on every existing site. A
    site the operator cannot see is refused exactly like an unknown one.
    """

    if context["administrator"]:
        _administrator(context, permission)
        visible = _call(lambda: _store().view_sites(context["operator_id"], True))
        if not any(site["site_id"] == site_id for site in visible):
            raise OperatorAccessError(404, None, "site not found")
        return
    grants = _call(lambda: _store().view_sites(context["operator_id"], False))
    role = next((site["role"] for site in grants if site["site_id"] == site_id), None)
    if role is None:
        raise OperatorAccessError(404, None, "site not found")
    if permission not in site_permissions(role):
        raise OperatorAccessError(403, "permission_denied", "this action is not allowed")


def operator_site_post(request: Request, permission: str, site_id: str | None) -> dict[str, Any]:
    """A POST on exactly one site: one operator session, a trusted origin, the session's CSRF token,
    and ``permission`` on ``site_id``. The administrative token is never a credential, and an
    administrator must also name one site. Returns the session context with ``site_id``.
    """

    _protected_read(request)
    context = _session_post(request)
    if not site_id:
        raise OperatorAccessError(400, "site_required", "select exactly one site")
    _site_entitlement(context, permission, site_id)
    return {**context, "site_id": site_id}


def operator_site_admin_post(request: Request, permission: str, site_id: str | None) -> dict[str, Any]:
    """``operator_site_post`` for an administrator-only global permission, with recent authentication.

    The permission is checked before anything about the target is read, so
    a refused caller learns nothing about it.
    """

    context = operator_site_post(request, permission, site_id)
    if not context["administrator"]:
        raise OperatorAccessError(403, "permission_denied", "this action is not allowed")
    if context["now"] - context["authenticated_at"] > RECENT_AUTHENTICATION:
        raise OperatorAccessError(403, "recent_authentication_required", "confirm your password to continue")
    return context


def operator_client_address(request: Request) -> str | None:
    """The client address recorded on audit events."""

    return _client(request)


def operator_site_reconfirm(request: Request, context: dict[str, Any], permission: str) -> None:
    """Check again, just before disclosure, that the same session still holds ``permission`` on the site
    with the same authority it was prepared under: an answer built with administrator reads is never
    disclosed to an operator who has since lost that role.

    Each check is its own short transaction, so no lock is held while an answer is prepared.
    """

    current = _session(request)
    if ((current["operator_id"], current.get("session_id"), bool(current["administrator"]))
            != (context["operator_id"], context.get("session_id"), bool(context["administrator"]))):
        raise OperatorAccessError(401, "session_expired", "the session has ended; sign in again")
    _site_entitlement(current, permission, context["site_id"])


def record_site_action(request: Request, context: dict[str, Any], *, event_type: str, outcome: str,
                       reason: str) -> None:
    """Audit the authenticated operator and site of a site-scoped action."""

    _call(lambda: _store().record_event(event_type=event_type, outcome=outcome, operator_id=context["operator_id"],
                                        site_id=context["site_id"], client_address=_client(request),
                                        reason=reason[:500]))


def operator_site_done(context: dict[str, Any]) -> None:
    """Count a successful site-scoped action as session activity."""

    _activity(context)


def _admin_read(request: Request, permission: str = "operators.manage") -> dict[str, Any]:
    _single_principal(request)
    context = _session(request)
    _administrator(context, permission)
    return context


def _admin_write(request: Request) -> dict[str, Any]:
    context = _session_post(request)
    if not context["administrator"]:
        _call(lambda: _store().record_event(event_type="operator-change-refused", outcome="refused",
                                            operator_id=context["operator_id"], client_address=_client(request),
                                            reason="permission_denied"))
    _administrator(context, "operators.manage")
    if context["now"] - context["authenticated_at"] > RECENT_AUTHENTICATION:
        raise OperatorAccessError(403, "recent_authentication_required",
                                  "confirm your password to continue")
    return context


def _password(value: str) -> str:
    return check_password_policy(value)


def _operator_id(value: str) -> str:
    if not re.fullmatch(_OPERATOR_ID, value):
        raise OperatorAccessError(404, None, "operator not found")
    return value


# ----- responses --------------------------------------------------------------


def _set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(SESSION_COOKIE, token, max_age=int(ABSOLUTE_TIMEOUT.total_seconds()), path="/",
                        secure=True, httponly=True, samesite="strict")


def _clear_cookie(response: Response, name: str) -> None:
    response.set_cookie(name, "", max_age=0, path="/", secure=True, httponly=True, samesite="strict")


def _view(context: dict[str, Any], token: str) -> dict[str, Any]:
    administrator = bool(context["administrator"])
    sites = _call(lambda: _store().view_sites(context["operator_id"], administrator))
    return {
        "account": {"operator_id": context["operator_id"], "username": context["username"],
                    "display_name": context["display_name"],
                    "must_change_password": bool(context["must_change_password"])},
        "administrator": administrator,
        "global_permissions": global_permissions(administrator),
        "sites": [{**site, "permissions": site_permissions(site["role"])} for site in sites],
        "csrf_token": csrf_token(token, context["csrf_nonce"]),
        "authenticated_at": context["authenticated_at"],
        "idle_expires_at": context["idle_expires_at"],
        "expires_at": context["expires_at"],
    }


def _fresh_view(response: Response, token: str) -> dict[str, Any]:
    """Set the session cookie and return the view of the session it names."""

    context = _call(lambda: _store().resolve_session(token))
    if context is None:
        raise OperatorAccessError(401, "session_expired", "the session has ended; sign in again")
    _set_session_cookie(response, token)
    return _view(context, token)


def _no_content(*clear: str) -> Response:
    response = Response(status_code=204, headers=_NO_STORE)
    for name in clear:
        _clear_cookie(response, name)
    return response


# ----- authentication routes ----------------------------------------------------


@router.get("/auth/login-challenge", response_model=LoginChallengeResponse)
def login_challenge(request: Request, response: Response) -> dict[str, Any]:
    _single_principal(request)
    cookie, login_token, expires_at = issue_login_challenge(_wall_clock())
    response.headers.update(_NO_STORE)
    response.set_cookie(LOGIN_COOKIE, cookie, max_age=int(LOGIN_CHALLENGE_LIFETIME.total_seconds()), path="/",
                        secure=True, httponly=True, samesite="strict")
    return {"login_token": login_token, "expires_at": expires_at}


@router.post("/auth/login", response_model=SessionView)
def login(payload: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
    _single_principal(request)
    _trusted_origin(request)
    if not login_challenge_matches(request.cookies.get(LOGIN_COOKIE), request.headers.get(CSRF_HEADER),
                                   _wall_clock()):
        raise OperatorAccessError(403, "csrf_failed", "request a new login challenge and retry")
    username = normalize_username(payload.username)
    key = attempt_key(username or payload.username.strip().lower())
    with HASH_GATE.slot():
        token = _call(lambda: _store().login(username, payload.password, attempt=key, client_address=_client(request),
                                             user_agent=_user_agent(request)))
    _clear_cookie(response, LOGIN_COOKIE)
    response.headers.update(_NO_STORE)
    return _fresh_view(response, token)


@router.post("/auth/logout", status_code=204)
def logout(request: Request) -> Response:
    _single_principal(request)
    _trusted_origin(request)
    token = request.cookies.get(SESSION_COOKIE)
    context = _call(lambda: _store().resolve_session(token)) if token else None
    if context is None:
        return _no_content(SESSION_COOKIE)
    context["token"] = token
    _csrf(request, context)
    _call(lambda: _store().end_session(context["session_id"], reason="logout", operator_id=context["operator_id"],
                                       client_address=_client(request)))
    return _no_content(SESSION_COOKIE)


@router.get("/auth/session", response_model=SessionView)
def session(request: Request, response: Response) -> dict[str, Any]:
    _single_principal(request)
    # Reading the session is not activity: a page that polls its timer does
    # not keep an idle session alive.
    context = _session(request, during_password_change=True)
    response.headers.update(_NO_STORE)
    return _view(context, context["token"])


@router.post("/auth/reauthenticate", response_model=SessionView)
def reauthenticate(payload: ReauthenticateRequest, request: Request, response: Response) -> dict[str, Any]:
    context = _session_post(request)
    with HASH_GATE.slot():
        token = _call(lambda: _store().reauthenticate(context, payload.password, client_address=_client(request)))
    if token is None:
        raise OperatorAccessError(401, "session_expired", "the session has ended; sign in again")
    response.headers.update(_NO_STORE)
    return _fresh_view(response, token)


@router.post("/auth/password", response_model=SessionView)
def change_password(payload: PasswordChangeRequest, request: Request, response: Response) -> dict[str, Any]:
    context = _session_post(request, during_password_change=True)
    new_password = _password(payload.new_password)
    with HASH_GATE.slot():
        token = _call(lambda: _store().change_password(context, payload.current_password, new_password,
                                                       client_address=_client(request)))
    if token is None:
        raise OperatorAccessError(401, "session_expired", "the session has ended; sign in again")
    response.headers.update(_NO_STORE)
    return _fresh_view(response, token)


@router.get("/auth/sessions", response_model=SessionList)
def sessions(request: Request, response: Response) -> dict[str, Any]:
    _single_principal(request)
    context = _session(request)
    response.headers.update(_NO_STORE)
    items = _call(lambda: _store().list_sessions(context["operator_id"], context["session_id"]))
    _activity(context)
    return {"items": items}


@router.post("/auth/sessions/{session_id}/revoke", status_code=204)
def revoke_session(session_id: str, request: Request) -> Response:
    context = _session_post(request)
    revoked = bool(re.fullmatch(_SESSION_ID, session_id)) and _call(
        lambda: _store().revoke_own_session(context["operator_id"], session_id, client_address=_client(request)))
    if not revoked:
        raise OperatorAccessError(404, None, "session not found")
    _activity(context)
    return _no_content(*((SESSION_COOKIE,) if session_id == context["session_id"] else ()))


# ----- access administration routes -------------------------------------------


@router.get("/admin/operators", response_model=OperatorPage)
def list_operators(
    request: Request,
    response: Response,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=1_000_000),
    status: str | None = Query(None, pattern="^(active|disabled)$"),
) -> dict[str, Any]:
    context = _admin_read(request)
    response.headers.update(_NO_STORE)
    return _done(context, _call(lambda: _store().list_operators(limit=limit, offset=offset, status=status)))


@router.get("/admin/operators/{operator_id}", response_model=OperatorSummary)
def get_operator(operator_id: str, request: Request, response: Response) -> dict[str, Any]:
    context = _admin_read(request)
    response.headers.update(_NO_STORE)
    return _done(context, _call(lambda: _store().get_operator(_operator_id(operator_id))))


@router.post("/admin/operators", response_model=OperatorSummary, status_code=201)
def create_operator(payload: CreateOperatorRequest, request: Request, response: Response) -> dict[str, Any]:
    context = _admin_write(request)
    username = normalize_username(payload.username)
    if username is None:
        raise OperatorAccessError(400, None, "username must be 3 to 64 of a-z, 0-9, '.', '_' or '-', "
                                             "starting with a letter or digit")
    display_name = clean_text(payload.display_name, field="display_name", maximum=120)
    password = _password(payload.temporary_password)
    with HASH_GATE.slot():
        password_hash = hash_password(password)
    response.headers.update(_NO_STORE)
    return _done(context, _call(lambda: _store().create_operator(
        context["operator_id"], username=username, display_name=display_name, password_hash=password_hash,
        administrator=payload.administrator, client_address=_client(request))))


def _status(operator_id: str, payload: StatusChangeRequest, request: Request, response: Response,
            status: str) -> dict[str, Any]:
    context = _admin_write(request)
    reason = clean_text(payload.reason, field="reason", maximum=500)
    response.headers.update(_NO_STORE)
    return _done(context, _call(lambda: _store().change_status(
        context["operator_id"], _operator_id(operator_id), expected_revision=payload.expected_revision,
        status=status, reason=reason, client_address=_client(request))))


@router.post("/admin/operators/{operator_id}/disable", response_model=OperatorSummary)
def disable_operator(operator_id: str, payload: StatusChangeRequest, request: Request,
                     response: Response) -> dict[str, Any]:
    return _status(operator_id, payload, request, response, "disabled")


@router.post("/admin/operators/{operator_id}/enable", response_model=OperatorSummary)
def enable_operator(operator_id: str, payload: StatusChangeRequest, request: Request,
                    response: Response) -> dict[str, Any]:
    return _status(operator_id, payload, request, response, "active")


@router.post("/admin/operators/{operator_id}/password-reset", response_model=OperatorSummary)
def reset_password(operator_id: str, payload: PasswordResetRequest, request: Request,
                   response: Response) -> dict[str, Any]:
    context = _admin_write(request)
    target = _operator_id(operator_id)
    password = _password(payload.temporary_password)
    with HASH_GATE.slot():
        password_hash = hash_password(password)
    response.headers.update(_NO_STORE)
    return _done(context, _call(lambda: _store().reset_password(
        context["operator_id"], target, expected_revision=payload.expected_revision, password_hash=password_hash,
        client_address=_client(request))))


@router.post("/admin/operators/{operator_id}/administrator", response_model=OperatorSummary)
def set_administrator(operator_id: str, payload: AdministratorChangeRequest, request: Request,
                      response: Response) -> dict[str, Any]:
    context = _admin_write(request)
    response.headers.update(_NO_STORE)
    return _done(context, _call(lambda: _store().set_administrator(
        context["operator_id"], _operator_id(operator_id), expected_revision=payload.expected_revision,
        administrator=payload.administrator, client_address=_client(request))))


@router.post("/admin/operators/{operator_id}/site-grants", response_model=OperatorSummary)
def set_site_grant(operator_id: str, payload: SiteGrantRequest, request: Request,
                   response: Response) -> dict[str, Any]:
    context = _admin_write(request)
    response.headers.update(_NO_STORE)
    return _done(context, _call(lambda: _store().set_site_grant(
        context["operator_id"], _operator_id(operator_id), expected_revision=payload.expected_revision,
        site_id=payload.site_id, role=payload.role, client_address=_client(request))))


@router.post("/admin/operators/{operator_id}/site-grants/{site_id}/revoke", response_model=OperatorSummary)
def revoke_site_grant(operator_id: str, site_id: str, payload: SiteGrantRevokeRequest, request: Request,
                      response: Response) -> dict[str, Any]:
    context = _admin_write(request)
    response.headers.update(_NO_STORE)
    return _done(context, _call(lambda: _store().revoke_site_grant(
        context["operator_id"], _operator_id(operator_id), expected_revision=payload.expected_revision,
        site_id=site_id, client_address=_client(request))))


@router.post("/admin/operators/{operator_id}/sessions/revoke", status_code=204)
def revoke_operator_sessions(operator_id: str, payload: SessionsRevokeRequest, request: Request) -> Response:
    context = _admin_write(request)
    reason = clean_text(payload.reason, field="reason", maximum=500)
    _call(lambda: _store().revoke_operator_sessions(context["operator_id"], _operator_id(operator_id),
                                                    reason=reason, client_address=_client(request)))
    _activity(context)
    return _no_content(*((SESSION_COOKIE,) if operator_id == context["operator_id"] else ()))


@router.get("/admin/operator-audit", response_model=AuthEventPage)
def operator_audit(
    request: Request,
    response: Response,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=1_000_000),
    operator_id: str | None = Query(None, pattern=_OPERATOR_ID),
) -> dict[str, Any]:
    context = _admin_read(request, "audit.read")
    response.headers.update(_NO_STORE)
    return _done(context, _call(lambda: _store().list_events(limit=limit, offset=offset, operator_id=operator_id)))


__all__ = ["router", "operator_access_error_response", "OperatorAccessError", "PasswordPolicyError"]


@router.get("/auth/advisor-configuration", response_model=AdvisorConfiguration)
def advisor_configuration(request: Request, response: Response):
    mark_protected_request(request)
    context = _admin_read(request)
    response.headers.update(_NO_STORE)
    return _done(context, _call(_store().advisor_configuration))


@router.post("/auth/advisor-configuration", response_model=AdvisorConfiguration)
def configure_advisor(request: Request, response: Response, payload: AdvisorConfiguration):
    mark_protected_request(request)
    context = _admin_write(request)
    response.headers.update(_NO_STORE)
    try:
        deployment_advisor(payload.provider, payload.model)
    except (ProviderUnavailableError, ValueError):
        raise OperatorAccessError(400, "invalid_configuration", "select an approved local configuration") from None
    result = _call(lambda: _store().configure_advisor(
        context["operator_id"], _client(request), **payload.model_dump()
    ))
    return _done(context, result)


def operator_advisor_provider():
    settings = _call(_store().advisor_configuration)
    return deployment_advisor(settings["provider"], settings["model"])
