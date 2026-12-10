"""Operator sessions for handler unit tests of protected reads (checkpoint 2).

Protected reads take the operator session; the shared administrative token is
not accepted on them. These helpers stand in for a resolved session so a
handler's own logic can be tested without PostgreSQL.
``test_operator_access_postgres`` exercises the real session, grants and HTTP
path.
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator
from unittest.mock import patch
from urllib.parse import urlencode

from starlette.requests import Request

from app.operator_access import SESSION_COOKIE, OperatorAccessError

OPERATOR_ID = "opr_" + "0" * 32
SESSION_ID = "ses_" + "0" * 32


def operator_request(*, session: bool = True, admin_token: str | None = None,
                     query: dict[str, str] | None = None) -> Request:
    """A GET request that carries a session cookie and, optionally, the administrative token."""

    headers = []
    if session:
        headers.append((b"cookie", f"{SESSION_COOKIE}=fixture-session".encode()))
    if admin_token is not None:
        headers.append((b"x-openassetwatch-admin-token", admin_token.encode()))
    return Request({"type": "http", "method": "GET", "path": "/", "headers": headers,
                    "query_string": urlencode(query or {}).encode()})


@contextmanager
def operator_session(*, administrator: bool = True, sites: dict[str, str] | None = None) -> Iterator[None]:
    """Resolve every session cookie to one operator.

    ``sites`` maps a granted site to its role; an administrator sees every site.
    """

    context = {
        "operator_id": OPERATOR_ID,
        "session_id": SESSION_ID,
        "administrator": administrator,
        "must_change_password": False,
    }
    grants = [{"site_id": site, "name": site, "role": role} for site, role in (sites or {}).items()]

    def resolve(request: Request, **_: object) -> dict[str, object]:
        if not request.cookies.get(SESSION_COOKIE):
            raise OperatorAccessError(401, "authentication_required", "sign in to continue")
        return dict(context)

    with patch("app.operator_access_api._session", side_effect=resolve), \
            patch("app.operator_access_api._activity"), \
            patch("app.operator_access_api._store") as store:
        store.return_value.view_sites.return_value = grants
        yield


@contextmanager
def held_route_body() -> Iterator[None]:
    """Run a held route's retained body, for tests of its logic only.

    Held reads refuse every session until a permission mapping is accepted;
    ``test_protected_reads`` asserts that refusal for each of them.
    """

    with patch("app.main.operator_read_held"):
        yield


@contextmanager
def held_route_refusal() -> Iterator[None]:
    """Restore a held route's refusal inside a module that patches it out with ``held_route_body``."""

    from app.operator_access_api import operator_read_held

    with patch("app.main.operator_read_held", operator_read_held):
        yield


def session_refusals(admin_token: str = "test-admin-token") -> tuple[tuple[Request, tuple[int, str]], ...]:
    """Requests every protected read refuses before its handler runs, with the expected ``(status, code)``.

    No session is unauthenticated, the administrative token alone is not a
    session, and a session together with the token is ambiguous.
    """

    return (
        (operator_request(session=False), (401, "authentication_required")),
        (operator_request(session=False, admin_token=admin_token), (401, "authentication_required")),
        (operator_request(admin_token=admin_token), (400, "ambiguous_principal")),
    )
