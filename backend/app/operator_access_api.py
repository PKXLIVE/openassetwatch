"""Operator access routes (accepted Operator Access Contracts, checkpoint 1).

Every route here authenticates with the operator session cookie. The shared
administrative token is never accepted: a request that carries it together
with a session cookie is refused as ambiguous, and one that carries only the
token has no session. Every POST needs a trusted ``Origin``; every POST made
with a session also needs that session's CSRF token, and the login POST needs
the login challenge instead. Refusals return ``{detail, code}``.
"""

from __future__ import annotations

import re
import unicodedata
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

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
    unknown_account_hash,
    verify_password,
)
from .operator_access_contracts import (
    AdministratorChangeRequest,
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


def _session(request: Request, *, touch: bool = True, during_password_change: bool = False) -> dict[str, Any]:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise OperatorAccessError(401, "authentication_required", "sign in to continue")
    context = _call(lambda: _store().resolve_session(token, touch=touch))
    if context is None:
        raise OperatorAccessError(401, "session_expired", "the session has ended; sign in again")
    if context["must_change_password"] and not during_password_change:
        raise OperatorAccessError(403, "password_change_required", "change the temporary password first")
    context["token"] = token
    return context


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

    context = _call(lambda: _store().resolve_session(token, touch=False))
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
    store = _store()
    client = _client(request)
    username = normalize_username(payload.username)
    key = attempt_key(username or payload.username.strip().lower())
    wait = _call(lambda: store.login_retry_after(key, client))
    if wait is not None:
        raise OperatorAccessError(429, "rate_limited", "too many attempts; wait and retry", retry_after=wait)
    with HASH_GATE.slot():
        account = _call(lambda: store.account_for_login(username)) if username else None
        verified = verify_password(payload.password, account["password_hash"] if account else unknown_account_hash())
    if not verified or account is None or account["status"] != "active":
        _call(lambda: store.record_event(event_type="login-failed", outcome="refused",
                                         operator_id=account["operator_id"] if account else None,
                                         client_address=client, attempt=key))
        raise OperatorAccessError(401, "invalid_credentials", "invalid username or password")
    token = _call(lambda: store.open_session(account, client_address=client, user_agent=_user_agent(request)))
    _clear_cookie(response, LOGIN_COOKIE)
    response.headers.update(_NO_STORE)
    return _fresh_view(response, token)


@router.post("/auth/logout", status_code=204)
def logout(request: Request) -> Response:
    _single_principal(request)
    _trusted_origin(request)
    token = request.cookies.get(SESSION_COOKIE)
    context = _call(lambda: _store().resolve_session(token, touch=False)) if token else None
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
    context = _session(request, touch=False, during_password_change=True)
    response.headers.update(_NO_STORE)
    return _view(context, context["token"])


def _secret_wait(store: SqlOperatorAccessStore, operator_id: str) -> None:
    wait = _call(lambda: store.secret_retry_after(operator_id))
    if wait is not None:
        raise OperatorAccessError(429, "rate_limited", "too many attempts; wait and retry", retry_after=wait)


@router.post("/auth/reauthenticate", response_model=SessionView)
def reauthenticate(payload: ReauthenticateRequest, request: Request, response: Response) -> dict[str, Any]:
    context = _session_post(request)
    store = _store()
    client = _client(request)
    _secret_wait(store, context["operator_id"])
    with HASH_GATE.slot():
        verified = verify_password(payload.password, context["password_hash"])
    if not verified:
        _call(lambda: store.record_event(event_type="reauthentication-failed", outcome="refused",
                                         operator_id=context["operator_id"], client_address=client))
        raise OperatorAccessError(401, "invalid_credentials", "the password is not correct")
    token = _call(lambda: store.rotate_session(context["session_id"], operator_id=context["operator_id"],
                                               client_address=client))
    if token is None:
        raise OperatorAccessError(401, "session_expired", "the session has ended; sign in again")
    response.headers.update(_NO_STORE)
    return _fresh_view(response, token)


@router.post("/auth/password", response_model=SessionView)
def change_password(payload: PasswordChangeRequest, request: Request, response: Response) -> dict[str, Any]:
    context = _session_post(request, during_password_change=True)
    store = _store()
    client = _client(request)
    new_password = _password(payload.new_password)
    _secret_wait(store, context["operator_id"])
    with HASH_GATE.slot():
        verified = verify_password(payload.current_password, context["password_hash"])
        if verified and verify_password(new_password, context["password_hash"]):
            raise OperatorAccessError(400, "password_policy", "the new password must differ from the current one")
        new_hash = hash_password(new_password) if verified else None
    if new_hash is None:
        _call(lambda: store.record_event(event_type="password-change-failed", outcome="refused",
                                         operator_id=context["operator_id"], client_address=client))
        raise OperatorAccessError(401, "invalid_credentials", "the current password is not correct")
    token = _call(lambda: store.change_password(context, new_hash=new_hash, client_address=client))
    if token is None:
        raise OperatorAccessError(401, "session_expired", "the session has ended; sign in again")
    response.headers.update(_NO_STORE)
    return _fresh_view(response, token)


@router.get("/auth/sessions", response_model=SessionList)
def sessions(request: Request, response: Response) -> dict[str, Any]:
    _single_principal(request)
    context = _session(request)
    response.headers.update(_NO_STORE)
    return {"items": _call(lambda: _store().list_sessions(context["operator_id"], context["session_id"]))}


@router.post("/auth/sessions/{session_id}/revoke", status_code=204)
def revoke_session(session_id: str, request: Request) -> Response:
    context = _session_post(request)
    revoked = bool(re.fullmatch(_SESSION_ID, session_id)) and _call(
        lambda: _store().revoke_own_session(context["operator_id"], session_id, client_address=_client(request)))
    if not revoked:
        raise OperatorAccessError(404, None, "session not found")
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
    _admin_read(request)
    response.headers.update(_NO_STORE)
    return _call(lambda: _store().list_operators(limit=limit, offset=offset, status=status))


@router.get("/admin/operators/{operator_id}", response_model=OperatorSummary)
def get_operator(operator_id: str, request: Request, response: Response) -> dict[str, Any]:
    _admin_read(request)
    response.headers.update(_NO_STORE)
    return _call(lambda: _store().get_operator(_operator_id(operator_id)))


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
    return _call(lambda: _store().create_operator(
        context["operator_id"], username=username, display_name=display_name, password_hash=password_hash,
        administrator=payload.administrator, client_address=_client(request)))


def _status(operator_id: str, payload: StatusChangeRequest, request: Request, response: Response,
            status: str) -> dict[str, Any]:
    context = _admin_write(request)
    reason = clean_text(payload.reason, field="reason", maximum=500)
    response.headers.update(_NO_STORE)
    return _call(lambda: _store().change_status(
        context["operator_id"], _operator_id(operator_id), expected_revision=payload.expected_revision,
        status=status, reason=reason, client_address=_client(request)))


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
    return _call(lambda: _store().reset_password(
        context["operator_id"], target, expected_revision=payload.expected_revision, password_hash=password_hash,
        client_address=_client(request)))


@router.post("/admin/operators/{operator_id}/administrator", response_model=OperatorSummary)
def set_administrator(operator_id: str, payload: AdministratorChangeRequest, request: Request,
                      response: Response) -> dict[str, Any]:
    context = _admin_write(request)
    response.headers.update(_NO_STORE)
    return _call(lambda: _store().set_administrator(
        context["operator_id"], _operator_id(operator_id), expected_revision=payload.expected_revision,
        administrator=payload.administrator, client_address=_client(request)))


@router.post("/admin/operators/{operator_id}/site-grants", response_model=OperatorSummary)
def set_site_grant(operator_id: str, payload: SiteGrantRequest, request: Request,
                   response: Response) -> dict[str, Any]:
    context = _admin_write(request)
    response.headers.update(_NO_STORE)
    return _call(lambda: _store().set_site_grant(
        context["operator_id"], _operator_id(operator_id), expected_revision=payload.expected_revision,
        site_id=payload.site_id, role=payload.role, client_address=_client(request)))


@router.post("/admin/operators/{operator_id}/site-grants/{site_id}/revoke", response_model=OperatorSummary)
def revoke_site_grant(operator_id: str, site_id: str, payload: SiteGrantRevokeRequest, request: Request,
                      response: Response) -> dict[str, Any]:
    context = _admin_write(request)
    response.headers.update(_NO_STORE)
    return _call(lambda: _store().revoke_site_grant(
        context["operator_id"], _operator_id(operator_id), expected_revision=payload.expected_revision,
        site_id=site_id, client_address=_client(request)))


@router.post("/admin/operators/{operator_id}/sessions/revoke", status_code=204)
def revoke_operator_sessions(operator_id: str, payload: SessionsRevokeRequest, request: Request) -> Response:
    context = _admin_write(request)
    reason = clean_text(payload.reason, field="reason", maximum=500)
    _call(lambda: _store().revoke_operator_sessions(context["operator_id"], _operator_id(operator_id),
                                                    reason=reason, client_address=_client(request)))
    return _no_content(*((SESSION_COOKIE,) if operator_id == context["operator_id"] else ()))


@router.get("/admin/operator-audit", response_model=AuthEventPage)
def operator_audit(
    request: Request,
    response: Response,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=1_000_000),
    operator_id: str | None = Query(None, pattern=_OPERATOR_ID),
) -> dict[str, Any]:
    _admin_read(request, "audit.read")
    response.headers.update(_NO_STORE)
    return _call(lambda: _store().list_events(limit=limit, offset=offset, operator_id=operator_id))


__all__ = ["router", "operator_access_error_response", "OperatorAccessError", "PasswordPolicyError"]
