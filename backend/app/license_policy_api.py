"""Site-scoped license policy review, evaluation and finding closure. EXPERIMENTAL; mounted by ``app.main``.

Reads require findings.read and inventory.read on the site. Proposing, approving, rejecting and evaluating
require the administrator-only policies.manage permission with recent authentication. Closing a finding
requires findings.suppress. A write rechecks the session, site, grant, administrator standing and (for
policies.manage) recent authentication on its own transaction, as soon as it holds the site lock and again
just before commit, and keeps those rows locked until commit, so a concurrent revocation either refuses the
write with nothing persisted or waits for it. Reads are reconfirmed before they are disclosed. No route
accepts evidence from the client. Every response in the namespace, including refusals produced before a
route runs (unknown path, wrong method, malformed or oversized body), is sent with no-store.
"""

from __future__ import annotations

import re
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator
from starlette.concurrency import run_in_threadpool

from .license_policy import PolicyError, parse_rules
from .license_policy_store import (LicensePolicyConflict, LicensePolicyNotFound, LicensePolicyUnauthorized,
                                   close_finding, decide_policy, evaluate_site, hold_operator_authority,
                                   list_findings, propose_policy, read_policy)
from .operator_access import RECENT_AUTHENTICATION, OperatorAccessError
from .operator_access_api import (PROTECTED_READ_STATE, mark_protected_request, operator_site_admin_post,
                                  operator_site_done, operator_site_post, operator_site_reconfirm)

_HEX64 = re.compile(r"[a-f0-9]{64}")
# The namespace itself and anything beneath it; never a sibling such as ``license-policyx``.
NAMESPACE = re.compile(r"/api/v1/sites/[^/]+/license-policy(?:/.*)?", re.DOTALL)
# The same-origin browser bridge refuses larger bodies; the backend admits no more.
MAX_BODY_BYTES = 16 << 10
_STRICT = ConfigDict(extra="forbid", strict=True)
_Revision = Annotated[int, Field(ge=0, lt=2**63)]


def _reason(value: str | None) -> str | None:
    if value is not None and (not 1 <= len(value) <= 500 or not value.isprintable() or value != value.strip()):
        raise ValueError("reason must be 1 to 500 printable characters")
    return value


class Proposal(BaseModel):
    model_config = _STRICT
    expected_revision: _Revision
    rules: dict[str, Any]


class Decision(BaseModel):
    model_config = _STRICT
    digest: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    reason: str | None = None

    _valid_reason = field_validator("reason")(classmethod(lambda cls, v: _reason(v)))


class Closure(BaseModel):
    model_config = _STRICT
    expected_revision: _Revision
    reason: str

    _valid_reason = field_validator("reason")(classmethod(lambda cls, v: _reason(v)))


def _conflict(exc: LicensePolicyConflict) -> OperatorAccessError:
    return OperatorAccessError(409, exc.code, exc.detail)


# The same refusals as the entry checks, so a revocation mid-request looks like one before it.
_UNAUTHORIZED = {
    "session": (401, "session_expired", "the session has ended; sign in again"),
    "site": (404, None, "site not found"),
    "permission": (403, "permission_denied", "this action is not allowed"),
    "recent_authentication": (403, "recent_authentication_required", "confirm your password to continue"),
}


def _run(operation):
    try:
        return operation()
    except LicensePolicyConflict as exc:
        raise _conflict(exc) from None
    except LicensePolicyNotFound:
        raise OperatorAccessError(404, None, "not found") from None
    except LicensePolicyUnauthorized as exc:
        raise OperatorAccessError(*_UNAUTHORIZED[exc.reason]) from None
    except OverflowError:
        raise OperatorAccessError(413, "capacity_exceeded", "too many declarations to evaluate") from None


def _read(request: Request, response: Response, site_id: str, load):
    context = operator_site_post(request, "findings.read", site_id)
    operator_site_reconfirm(request, context, "inventory.read")
    result = _run(lambda: load(site_id))
    for permission in ("findings.read", "inventory.read"):
        operator_site_reconfirm(request, context, permission)
    operator_site_done(context)
    response.headers["Cache-Control"] = "private, no-store"
    return result


def _write(response: Response, context: dict[str, Any], permission: str, operation, *,
           recent_authentication: bool):
    """Run ``operation(authorize)``; the store calls ``authorize(conn)`` on its own write transaction."""

    def authorize(conn) -> None:
        hold_operator_authority(conn, operator_id=context["operator_id"], session_id=context["session_id"],
                                administrator=bool(context["administrator"]), site_id=context["site_id"],
                                permission=permission,
                                recent_authentication=RECENT_AUTHENTICATION if recent_authentication else None)

    result = _run(lambda: operation(authorize))
    operator_site_done(context)
    response.headers["Cache-Control"] = "private, no-store"
    return result


class LicensePolicyNamespaceNoStore:
    """Mark every request in the namespace as protected before routing or body limits run.

    ``ProtectedReadNoStoreMiddleware`` must wrap this, and this must wrap the body limit, so early
    ``400``, ``404``, ``405``, ``413`` and ``422`` refusals are sent with no-store like every answer.
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "http" and NAMESPACE.fullmatch(str(scope.get("path") or "")):
            scope.setdefault("state", {})[PROTECTED_READ_STATE] = True
        await self.app(scope, receive, send)


def build_license_policy_router() -> APIRouter:
    router = APIRouter(prefix="/api/v1/sites/{site_id}/license-policy",
                       dependencies=[Depends(mark_protected_request)])

    @router.post("")
    def policy(site_id: str, request: Request, response: Response):
        return _read(request, response, site_id, read_policy)

    @router.post("/findings")
    def findings(site_id: str, request: Request, response: Response):
        return _read(request, response, site_id, list_findings)

    @router.post("/proposals")
    def propose(site_id: str, payload: Proposal, request: Request, response: Response):
        context = operator_site_admin_post(request, "policies.manage", site_id)
        try:
            rules = parse_rules(payload.rules)
        except PolicyError as exc:
            raise OperatorAccessError(422, "invalid_rules", str(exc)) from None
        return _write(response, context, "policies.manage", lambda authorize: propose_policy(
            site_id, rules, expected_revision=payload.expected_revision, actor=context["operator_id"],
            authorize=authorize), recent_authentication=True)

    def decide(site_id: str, revision: int, payload: Decision, request: Request, response: Response,
               approve: bool):
        context = operator_site_admin_post(request, "policies.manage", site_id)
        if not 0 < revision < 2**63:
            raise OperatorAccessError(400, None, "invalid revision")
        return _write(response, context, "policies.manage", lambda authorize: decide_policy(
            site_id, revision, digest=payload.digest, approve=approve, actor=context["operator_id"],
            reason=payload.reason, authorize=authorize), recent_authentication=True)

    @router.post("/revisions/{revision}/approve")
    def approve(site_id: str, revision: int, payload: Decision, request: Request, response: Response):
        return decide(site_id, revision, payload, request, response, True)

    @router.post("/revisions/{revision}/reject")
    def reject(site_id: str, revision: int, payload: Decision, request: Request, response: Response):
        return decide(site_id, revision, payload, request, response, False)

    @router.post("/evaluate")
    async def evaluate(site_id: str, request: Request, response: Response):
        context = await run_in_threadpool(operator_site_admin_post, request, "policies.manage", site_id)
        # Evaluation reads only protected stored declarations; any client-supplied content is refused.
        if request.query_params or await request.body():
            raise OperatorAccessError(400, "unexpected_input", "evaluation accepts no request content")
        return await run_in_threadpool(lambda: _write(
            response, context, "policies.manage",
            lambda authorize: evaluate_site(site_id, actor=context["operator_id"], authorize=authorize),
            recent_authentication=True))

    @router.post("/findings/{finding_key}/close")
    def close(site_id: str, finding_key: str, payload: Closure, request: Request, response: Response):
        context = operator_site_post(request, "findings.suppress", site_id)
        if not _HEX64.fullmatch(finding_key):
            raise OperatorAccessError(400, None, "invalid finding")
        return _write(response, context, "findings.suppress", lambda authorize: close_finding(
            site_id, finding_key, expected_revision=payload.expected_revision, reason=payload.reason,
            actor=context["operator_id"], authorize=authorize), recent_authentication=False)

    return router
